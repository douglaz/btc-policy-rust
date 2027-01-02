//! The setup input, published configuration, and verification of the sealed set.

#[path = "../src/independence.rs"]
mod independence;
mod support;

use policy_btc::account::Account;
use policy_btc::descriptor::{base58check_decode, base58check_encode};
use policy_btc::rev5::{canonical_destination, Vault};
use policy_crypto::{
    rev5::{child_mac, random, Key},
    sha256,
};
use policy_fed::rev5::{
    read_ceremony, read_policy, setup, verify_policy, GuardianConfig, WALLET_POLICY,
};
use policy_operator::funding::deposit_address;
use policy_operator::rev5::check_backup;
use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

struct Fixture {
    root: PathBuf,
    spec: Value,
    members: Vec<(Key, [u8; 33])>,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

impl Fixture {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "setup-artifact-{}",
            hex::encode(random::<8>().unwrap())
        ));
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let mut spec = support::sample();
        spec["recovery_timelock"] = json!(4194308);
        spec["policy"]["hold_secs"] = json!(15);
        spec["policy"]["duress_delay_secs"] = json!(1);
        let mut members: Vec<_> = (0..3).map(|_| support::member()).collect();
        members.sort_by_key(|(key, _)| key.public_key());
        Self {
            root,
            spec,
            members,
        }
    }

    fn mainnet(mut self) -> Self {
        support::mainnet(&mut self.spec);
        self
    }

    fn published(vector: &Value) -> Self {
        let mut fixture = Self::new();
        if vector["network"] == "bitcoin" {
            fixture = fixture.mainnet();
        }
        fixture.members = vector["guardians"]
            .as_array()
            .unwrap()
            .iter()
            .map(|guardian| {
                let (key, parent) = Key::guardian(
                    || Key::from_hex(guardian["parent_secret"].as_str().unwrap().as_bytes()),
                    child_mac,
                )
                .unwrap();
                assert_eq!(
                    json!(hex::encode(key.public_key())),
                    guardian["signing_pubkey"]
                );
                (key, parent)
            })
            .collect();
        fixture.members.sort_by_key(|(key, _)| key.public_key());
        let spec = fixture.spec.as_object_mut().unwrap();
        spec.insert("network".into(), vector["network"].clone());
        spec.remove("user_pubkey");
        spec.remove("recovery_pubkeys");
        spec.insert(
            "recovery_timelock".into(),
            vector["recovery_timelock"].clone(),
        );
        spec.insert("wallet_policy".into(), json!(true));
        spec.insert("user_xpub".into(), vector["user"]["xpub"].clone());
        spec.insert(
            "recovery_xpubs".into(),
            vector["recovery"]
                .as_array()
                .unwrap()
                .iter()
                .map(|key| key["xpub"].clone())
                .collect(),
        );
        fixture
    }

    fn bundles(&self) -> Vec<(setup::Bundle, Vec<String>)> {
        self.members
            .iter()
            .zip(9001..)
            .map(|((key, parent), port)| {
                (
                    support::bundle(key, *parent),
                    vec![format!("127.0.0.1:{port}")],
                )
            })
            .collect()
    }

    fn sealed(&self, name: &str) -> PathBuf {
        let out = self.root.join(name).join("sealed");
        let keys = self.members.iter().map(|(key, _)| key).collect::<Vec<_>>();
        support::sealed(&out, &self.spec, self.bundles(), &keys).unwrap();
        out
    }
}

fn names(folder: &Path) -> Vec<String> {
    let mut names: Vec<_> = fs::read_dir(folder)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

/// Replace one sealed file, and its hash in the index, so that only its content can be refused.
fn replace(sealed: &Path, name: &str, text: &str) {
    fs::write(sealed.join(name), text).unwrap();
    let path = sealed.join("backup-index.json");
    let mut index: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    index["files"][name] = json!(hex::encode(sha256(text.as_bytes())));
    fs::write(path, index.to_string()).unwrap();
}

fn vectors() -> Vec<Value> {
    serde_json::from_str(include_str!("data/wallet-policy.json")).unwrap()
}

/// `CNF-186`: from the public keys alone the ceremony seals `WIR-44`'s files. The option changes no other
/// file of the set, and the same definite keys without it seal none.
#[test]
fn the_published_vaults_seal_the_published_wallet_policies() {
    for vector in vectors() {
        let mut ceremony = Fixture::published(&vector);
        let sealed = ceremony.sealed("with");
        let read = |name: &str| fs::read_to_string(sealed.join(name)).unwrap();
        assert_eq!(json!(read(WALLET_POLICY)), vector["wallet_policy_json"]);
        assert_eq!(
            json!(read("descriptor.txt").trim()),
            vector["vault_descriptor"]
        );
        assert_eq!(json!(read("wallet-id.txt").trim()), vector["wallet_id"]);
        let manifest = read_ceremony(&sealed).unwrap();
        assert_eq!(
            json!(deposit_address(&manifest).unwrap()),
            vector["address"]
        );
        let people = std::iter::once(&vector["user"]).chain(vector["recovery"].as_array().unwrap());
        for person in people.clone() {
            let account = Account::admit(
                person["xpub"].as_str().unwrap(),
                vector["network"] == "bitcoin",
            );
            assert_eq!(
                json!(hex::encode(account.unwrap().derivation())),
                person["derivation"]
            );
        }
        assert!(!names(sealed.parent().unwrap()).contains(&WALLET_POLICY.into()));

        let keys: Vec<_> = people.map(|person| person["pubkey"].clone()).collect();
        let spec = ceremony.spec.as_object_mut().unwrap();
        for added in ["wallet_policy", "user_xpub", "recovery_xpubs"] {
            spec.remove(added);
        }
        spec.extend([
            ("user_pubkey".into(), keys[0].clone()),
            ("recovery_pubkeys".into(), json!(keys[1..])),
        ]);
        let plain = ceremony.sealed("without");
        let mut expected = names(&sealed);
        expected.retain(|name| name != WALLET_POLICY);
        assert_eq!(names(&plain), expected);
        for name in expected.iter().filter(|name| *name != "backup-index.json") {
            assert_eq!(
                fs::read_to_string(plain.join(name)).unwrap(),
                read(name),
                "{name}"
            );
        }
    }
}

fn altered(text: &str, change: impl Fn(&mut Vec<u8>)) -> String {
    let (origin, key) = text.rsplit_once(']').unwrap();
    let mut bytes = base58check_decode(key).unwrap();
    change(&mut bytes);
    format!("{origin}]{}", base58check_encode(&bytes))
}

/// `CNF-187`: the check of the sealed file, by both readers of a whole set. The index is refreshed, so
/// that only the content can be refused.
#[test]
fn a_changed_wallet_policy_is_refused_and_binds_no_other_command() {
    let vector = &vectors()[0];
    let ceremony = Fixture::published(vector);
    let sealed = ceremony.sealed("set");
    let text = vector["wallet_policy_json"].as_str().unwrap();
    let keys: Vec<String> = serde_json::from_str::<Value>(text).unwrap()["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|key| key.as_str().unwrap().to_owned())
        .collect();
    let verify =
        |folder: &Path| read_ceremony(folder).and_then(|manifest| verify_policy(folder, &manifest));
    let swap = |text: &str, first: &str, second: &str| {
        text.replace(first, "\0")
            .replace(second, first)
            .replace('\0', second)
    };
    let other = Account::guardian(Key::generate().unwrap().public_key(), true)
        .unwrap()
        .text;
    let exchanged = swap(text, &keys[1], &keys[2]);
    for (changed, reason) in [
        (swap(text, &keys[0], &keys[4]), "child of key 0 is not"),
        (text.replace(&keys[2], &other), "child of key 2 is not"),
        (swap(text, &keys[5], &keys[6]), "child of key 5 is not"),
        (exchanged.clone(), "child of key 1 is not"),
        (swap(text, "@1/", "@2/"), "canonical"),
        (swap(&exchanged, "@1/", "@2/"), "child of key 1 is not"),
        (text.replace("multi(2,@1", "multi(3,@1"), "canonical"),
        (text.replace("4224679", "4224678"), "canonical"),
        (text.replace("/**", "/<0;1>/*"), "canonical"),
        (text.replace("/**", "/<1;0>/*"), "canonical"),
        (
            text.replace(&keys[1], &altered(&keys[1], |key| key[13] ^= 1)),
            "key 1 is not written",
        ),
        (
            text.replace(&keys[1], &altered(&keys[1], |key| key[4] = 1)),
            "key 1 is not written",
        ),
        (
            text.replace(&keys[1], &keys[1].replace("/0]", "/1]")),
            "key 1 is not written",
        ),
        (
            text.replace(&format!(",\"{}\"", keys[6]), ""),
            "it has 6 keys and the vault 7",
        ),
        (text.replace("]}", "],\"name\":\"vault\"}"), "unknown field"),
        (
            format!(
                "{{{},{}}}",
                &text[text.find("\"keys\"").unwrap()..text.len() - 1],
                &text[1..text.find(",\"keys\"").unwrap()]
            ),
            "canonical",
        ),
        (text.replace("\"keys\":", "\"keys\": "), "canonical"),
        (format!("{text}\n"), "canonical"),
        (text.replace("wsh", "\\u0077sh"), "canonical"),
        (text.replace("48'", "48h"), "key 0 is not written"),
        (text.replace("48'", &"9".repeat(16_384)), "size limit"),
    ] {
        assert_ne!(changed, text, "{reason}");
        replace(&sealed, WALLET_POLICY, &changed);
        for refused in [
            check_backup(&sealed, None).map(drop).unwrap_err(),
            verify(&sealed).unwrap_err(),
        ] {
            assert!(
                refused.starts_with("wallet-policy.json: ") && refused.contains(reason),
                "{refused}: {reason}"
            );
        }
        // The commands that need nothing of the file still take the vault.
        read_ceremony(&sealed).unwrap();
    }
    // Nothing binds the fingerprint of a person's origin.
    replace(
        &sealed,
        WALLET_POLICY,
        &text.replace("3442193e", "3442193f"),
    );
    check_backup(&sealed, None).unwrap();
    verify(&sealed).unwrap();

    let says = |part: &str| {
        let output = Command::new(env!("CARGO_BIN_EXE_btc-policy-operator-rs"))
            .args([Path::new("backup"), Path::new("verify"), &sealed])
            .output()
            .unwrap();
        let text = String::from_utf8([output.stdout, output.stderr].concat()).unwrap();
        assert!(text.contains(part), "{text}");
        // The two proofs were not given.
        output.status.code() == Some(3)
    };
    assert!(says("wallet policy file: yes"));
    fs::remove_file(sealed.join(WALLET_POLICY)).unwrap();
    assert!(!says("wallet-policy.json: No such file"));
    let lost = |cold| {
        let manifest = read_ceremony(&sealed).unwrap();
        let vault = Vault::parse(&manifest.vault_descriptor).unwrap();
        read_policy(&sealed, &vault, manifest.network == "bitcoin", cold)
            .map(|accounts| accounts.is_some())
    };
    assert!([false, true]
        .map(lost)
        .into_iter()
        .all(|read| read.unwrap_err().contains("missing from the sealed set")));
    let path = sealed.join("backup-index.json");
    let whole = fs::read_to_string(&path).unwrap();
    fs::write(&path, format!("{whole:<16385}")).unwrap();
    assert!(lost(false)
        .unwrap_err()
        .contains("backup-index.json: artifact exceeds"));
    assert_eq!(lost(true), Ok(false));
    // The file without its index entry, and beside an index that cannot be read.
    fs::write(sealed.join(WALLET_POLICY), text).unwrap();
    assert!(verify(&sealed)
        .unwrap_err()
        .contains("backup-index.json: artifact exceeds"));
    assert_eq!(lost(true), Ok(true));
    let mut index: Value = serde_json::from_str(&whole).unwrap();
    index["files"]
        .as_object_mut()
        .unwrap()
        .remove(WALLET_POLICY)
        .unwrap();
    fs::write(&path, index.to_string()).unwrap();
    assert!(verify(&sealed)
        .unwrap_err()
        .contains("backup-index.json does not name it"));
    assert_eq!(lost(true), Ok(true));
    fs::remove_file(sealed.join(WALLET_POLICY)).unwrap();
    fs::write(&path, whole).unwrap();
    let mut index: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    index["files"]
        .as_object_mut()
        .unwrap()
        .remove(WALLET_POLICY)
        .unwrap();
    fs::write(&path, index.to_string()).unwrap();
    assert!(says("wallet policy file: none"));
    fs::write(sealed.join(WALLET_POLICY), text).unwrap();
    assert!(!says(
        "\"wallet-policy.json\": it is not a file of the sealed set. Fix: "
    ));
}

#[test]
fn receive_and_balance_take_only_a_live_vault() {
    // A mainnet set, because the older commands refuse one.
    let ceremony = Fixture::new().mainnet();
    let sealed = ceremony.sealed("vault");
    let folder = sealed.to_str().unwrap();
    // Nothing listens at the backend's address, and there is no cookie file.
    let backend = [
        "--core",
        "127.0.0.1:1",
        "--core-auth",
        "/nonexistent/cookie",
    ];
    let run = |command: &str, args: &[&str]| {
        let mut run = Command::new(env!("CARGO_BIN_EXE_btc-policy-operator-rs"));
        run.arg(command).args(args);
        if command == "balance" {
            run.args(backend);
        }
        let output = run.output().unwrap();
        let text = |bytes| String::from_utf8(bytes).unwrap();
        (
            output.status.code().unwrap(),
            text(output.stdout),
            text(output.stderr),
        )
    };
    // A file that names a secret is not looked at (`OPR-10`).
    fs::write(sealed.join("coordinator-auth.secret"), "decoy").unwrap();
    let (status, address, note) = run("receive", &["--sealed", folder]);
    assert_eq!(status, 0, "{note}");
    assert!(address.starts_with("bc1q") && address.len() == 63 && address.ends_with('\n'));
    assert!(
        note.contains("on bitcoin. Every deposit reuses it"),
        "{note}"
    );
    assert!(run("balance", &["--sealed", folder])
        .2
        .contains("connect 127.0.0.1:1"));
    // The test signer says so before it looks at a file or at the key (`OPR-30`).
    let sign = [
        "--sealed",
        folder,
        "--key",
        "/nonexistent/key",
        "--psbt",
        "/nonexistent/psbt",
    ];
    let (status, out, note) = run("test-sign", &sign);
    assert!(
        status == 1 && out.is_empty() && note.contains("the vault is on mainnet"),
        "{note}"
    );
    // A command line that names no command is a usage error (`OPR-4`).
    for wrong in ["", "spent"] {
        let (status, out, note) = run(wrong, &[]);
        assert!(
            status == 2 && out.is_empty() && note.contains("Usage: "),
            "{note}"
        );
    }
    // What standard output did not take is no success (`OPR-4`).
    let key = ceremony.root.join("lost-key");
    for command in [
        ["receive", "--sealed", folder].to_vec(),
        vec!["key", "new", "--out", key.to_str().unwrap()],
    ] {
        let lost = Command::new(env!("CARGO_BIN_EXE_btc-policy-operator-rs"))
            .args(&command)
            .stdout(fs::File::open("/dev/null").unwrap())
            .output()
            .unwrap();
        assert_eq!(lost.status.code(), Some(1), "{command:?}");
        assert!(String::from_utf8(lost.stderr)
            .unwrap()
            .contains("the output cannot be written"));
    }

    let manifest = |change: &dyn Fn(&mut Value)| {
        let text = fs::read_to_string(sealed.join("manifest.json")).unwrap();
        let mut manifest: Value = serde_json::from_str(&text).unwrap();
        change(&mut manifest);
        manifest.to_string()
    };
    let other = json!(ceremony.spec["user_pubkey"]);
    for (name, text, reason) in [
        (
            "wallet-id.txt",
            "00".repeat(32),
            "wallet-id.txt does not match the sealed manifest",
        ),
        (
            "descriptor.txt",
            "wsh()".into(),
            "descriptor.txt does not match the sealed manifest",
        ),
        (
            "manifest.json",
            manifest(&|set| set["network"] = json!("signet")),
            "manifest hash mismatch",
        ),
        (
            "manifest.json",
            manifest(&|set| {
                set["nodes"][0]["channel_endorsement"] =
                    set["nodes"][1]["channel_endorsement"].clone()
            }),
            "invalid channel endorsement",
        ),
        // The revision is judged before the fields, which another revision may name otherwise.
        (
            "manifest.json",
            json!({"protocol_version": 4, "user": other}).to_string(),
            "of revision 4",
        ),
        (
            "manifest.json",
            r#"{"share": [1e400], "protocol_version": 6}"#.into(),
            "of revision 6",
        ),
        ("manifest.json", "[4]".into(), "invalid type"),
    ] {
        let kept = fs::read_to_string(sealed.join(name)).unwrap();
        fs::write(sealed.join(name), text).unwrap();
        for command in ["receive", "balance"] {
            let (status, out, err) = run(command, &["--sealed", folder]);
            assert_eq!((status, out.as_str()), (1, ""), "{command} {reason}");
            assert!(err.contains(reason), "{command}: {err}");
        }
        fs::write(sealed.join(name), kept).unwrap();
    }
    for args in [
        &[][..],
        &["--sealed", folder, "--index", "0"],
        &["--sealed", folder, "--sealed", folder],
    ] {
        for command in ["receive", "balance"] {
            assert_eq!(run(command, args).0, 2, "{command} {args:?}");
        }
    }
    let (status, help, _) = run("receive", &["--sealed", "/nonexistent", "--help"]);
    assert!(status == 0 && help.contains("every deposit reuses it"));
    let (status, help, _) = run("balance", &["--help"]);
    assert!(status == 0 && help.contains("confirmed-chain total, not what you can spend now"));
}

#[test]
fn the_published_setup_input_reproduces_the_configuration() {
    let spec: Value = serde_json::from_str(include_str!("data/setup.json")).unwrap();
    let vector: Value =
        serde_json::from_str(include_str!("../../policy-fed/testdata/setup.json")).unwrap();
    let bundles = vector["bundles"]
        .as_array()
        .unwrap()
        .iter()
        .zip(spec["guardians"].as_array().unwrap())
        .map(|(bundle, code)| {
            let bundle = serde_json::from_value(bundle.clone()).unwrap();
            let code = setup::Pairing::read(code.as_str().unwrap()).unwrap();
            (bundle, code.endpoints)
        })
        .collect();
    let (manifest, config) = support::unsigned(&spec, bundles).unwrap();
    let text = config.render();
    assert_eq!(text, include_str!("data/configuration.toml"));
    policy_fed::rev5::check_configuration(&text, &manifest, false).unwrap();
    let digest = setup::check_digest(&text);
    assert_eq!(json!(hex::encode(digest)), vector["check_digest"]);
    assert_eq!(json!(setup::check_code(&digest)), vector["check_code"]);
}

#[test]
fn setup_input_is_closed_and_pasted_input_is_private() {
    let mut fixture = Fixture::new();
    let text = fixture.spec.to_string();
    support::validate_input(&text).unwrap();
    for required in [
        "max_msg_bytes",
        "hot_max_per_tx",
        "hot_max_per_window",
        "hot_window_secs",
        "max_derivation_index",
        "escape_feerate_floor",
        "escape_coverage_pct",
        "policy_version",
        "refresh_min_interval_secs",
        "refresh_max_feerate",
        "max_commitment_age_secs",
    ] {
        let mut missing = fixture.spec.clone();
        assert!(missing["policy"]
            .as_object_mut()
            .unwrap()
            .remove(required)
            .is_some());
        assert!(
            support::validate_input(&missing.to_string()).is_err(),
            "{required}"
        );
    }
    for bad in [
        text.replacen(r#""network":"#, r#""network":"regtest","network":"#, 1),
        text.replace(r#""hold_secs":15"#, r#""hold_secs":9.5"#),
        text.replace(r#""hold_secs":15"#, r#""hold_secs":1e3"#),
        text.replace(r#""hold_secs":15"#, r#""hold_secs":9007199254740992"#),
        text.replacen("{", r#"{"credential":"sample private value","#, 1),
    ] {
        assert_ne!(text, bad);
        let err = support::validate_input(&bad).unwrap_err();
        assert!(err.contains("invalid setup input"));
        assert!(!err.contains("sample private value"));
    }
    fixture.spec["user_xpub"] = json!("extra field for another key mode");
    assert!(support::validate_input(&fixture.spec.to_string())
        .unwrap_err()
        .contains("wallet_policy"));
    fixture.spec["wallet_policy"] = json!(true);
    fixture.spec.as_object_mut().unwrap().remove("user_xpub");
    assert!(support::validate_input(&fixture.spec.to_string()).is_err());
}

#[test]
fn the_configuration_applies_the_timing_ranges_and_defaults() {
    let mut fixture = Fixture::new();
    fixture.spec["policy"]
        .as_object_mut()
        .unwrap()
        .remove("hold_secs");
    fixture.spec["policy"]
        .as_object_mut()
        .unwrap()
        .remove("duress_delay_secs");
    let (_, config) = support::unsigned(&fixture.spec, fixture.bundles()).unwrap();
    assert_eq!(
        (config.hold_secs, config.duress_delay_secs),
        (21_600, 21_600)
    );
    let text = config.render();
    for (changed, reason) in [
        (
            text.replace("duress_delay_secs = 21600", "duress_delay_secs = 0"),
            "duress_delay_secs",
        ),
        (
            text.replace("hold_secs = 21600", "hold_secs = 172800"),
            "hold_secs",
        ),
        (
            text.replace("combine_slack_secs = 3600", "combine_slack_secs = 19"),
            "combine_slack_secs",
        ),
        (
            text.replace("epsilon_secs = 60", "epsilon_secs = 172801"),
            "epsilon_secs",
        ),
        (
            text.replace("delivery_horizon_secs = 60", "delivery_horizon_secs = 0"),
            "delivery_horizon_secs",
        ),
    ] {
        assert_ne!(changed, text);
        assert!(GuardianConfig::parse(&changed)
            .err()
            .unwrap()
            .contains(reason));
    }
    fixture = fixture.mainnet();
    fixture.spec["escape_operator"] = json!({"recipient": 1, "endpoint": "127.0.0.1:9100"});
    let (_, config) = support::unsigned(&fixture.spec, fixture.bundles()).unwrap();
    assert!(GuardianConfig::parse(&config.render())
        .err()
        .unwrap()
        .contains("test networks only"));
}

#[test]
fn the_backup_index_and_the_configuration_are_checked_in_order() {
    let fixture = Fixture::new();
    let sealed = fixture.sealed("vault");
    let manifest = check_backup(&sealed, None).unwrap();
    let path = sealed.join("backup-index.json");
    let index = fs::read_to_string(&path).unwrap();
    for changed in [
        index.replacen("{", "{\"generation\":\"other\",", 1),
        index.replacen("{", "{\"extra\":null,", 1),
        index.replace("configuration.toml", "../configuration.toml"),
    ] {
        fs::write(&path, changed).unwrap();
        assert!(check_backup(&sealed, None)
            .err()
            .unwrap()
            .starts_with("backup-index.json:"));
    }
    fs::write(&path, index).unwrap();
    let name = "configuration.toml";
    let config = fs::read_to_string(sealed.join(name)).unwrap();
    for changed in [
        format!("{config}# comment\n"),
        config.replace("\n", "\r\n"),
        config.replace("policy_version = 1", "policy_version = +1"),
        config.replace("policy_version = 1", "policy_version = 2"),
        format!("credential = \"placeholder\"\n{config}"),
        config.replace(
            "hot_max_per_window = 100000000",
            "hot_max_per_window = 9007199254740992",
        ),
    ] {
        assert_ne!(changed, config);
        replace(&sealed, name, &changed);
        assert!(check_backup(&sealed, None)
            .err()
            .unwrap()
            .starts_with("configuration.toml:"));
    }
    let wrong_backup =
        json!({"vault_descriptor":manifest.vault_descriptor,"network":"signet"}).to_string();
    replace(&sealed, "descriptor-backup.json", &wrong_backup);
    assert!(check_backup(&sealed, None)
        .err()
        .unwrap()
        .starts_with("descriptor-backup.json:"));
    let saved = json!({"vault_descriptor":manifest.vault_descriptor,"network":manifest.network})
        .to_string();
    replace(&sealed, "descriptor-backup.json", &saved);
    let other = check_backup(&sealed, Some(&"00".repeat(32))).err().unwrap();
    assert!(other.starts_with("manifest.json: this is the backup of generation"));
    replace(&sealed, name, &config);
    check_backup(&sealed, Some(&manifest.manifest_hash)).unwrap();
}

#[test]
fn the_operator_confirms_the_recovery_timelock_before_it_pairs() {
    let mut fixture = Fixture::new().mainnet();
    fixture.spec["recovery_timelock"] = json!(0x0040_0000 | 15188);
    let key = Key::generate().unwrap();
    fixture.spec["coordinator_auth_pubkey"] = json!(hex::encode(key.public_key()));
    fixture.spec["guardians"] = json!(["invalid-code", "invalid-code", "invalid-code"]);
    let input = fixture.root.join("input.json");
    fs::write(&input, fixture.spec.to_string()).unwrap();
    let credential = fixture.root.join("credential");
    fs::write(&credential, hex::encode(key.secret_bytes())).unwrap();
    fs::set_permissions(&credential, fs::Permissions::from_mode(0o600)).unwrap();
    let out = fixture.root.join("out");
    let setup = |typed: &str| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_btc-policy-operator-rs"))
            .args(["setup", "--key"])
            .arg(&credential)
            .arg("--out")
            .arg(&out)
            .arg("--input")
            .arg(&input)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        command.stdin.take().unwrap().write_all(typed.as_bytes()).unwrap();
        let output = command.wait_with_output().unwrap();
        assert!(!out.exists());
        String::from_utf8(output.stderr).unwrap()
    };
    for (typed, reason) in [
        ("yes\n", "was not confirmed"),
        ("90.00 days\n", "invalid pairing"),
    ] {
        let error = setup(typed);
        assert!(
            error.contains("90.00 days (7776256 s, 15188 units of 512 seconds, raw value 4209492)")
        );
        assert!(error.contains(reason), "{error}");
    }

    // `MAN-29`: a Hold below the duress delay is asked about on every network, and never refused.
    let mut signet = Fixture::new();
    for name in ["recovery_timelock", "coordinator_auth_pubkey", "guardians"] {
        signet.spec[name] = fixture.spec[name].clone();
    }
    signet.spec["network"] = json!("signet");
    for (spec, lock) in [(&mut fixture.spec, "90.00 days\n"), (&mut signet.spec, "yes\n")] {
        spec["policy"]["duress_delay_secs"] = json!(21_600);
        for (hold, asked) in [
            (120, Some("120 (0 h 02 min 00 s) is below duress_delay_secs 21600 (6 h 00 min 00 s)")),
            (120, Some("What remains of it is 0 h 01 min 00 s.")),
            (30, Some("What remains of it is 0 h 00 min 00 s.")),
            (21_600, None),
        ] {
            spec["policy"]["hold_secs"] = json!(hold);
            fs::write(&input, spec.to_string()).unwrap();
            for (answer, reason) in [("yes\n", "invalid pairing"), ("no\n", "No guardian was paired")] {
                let error = setup(&format!("{lock}{answer}"));
                let reason = if asked.is_some() { reason } else { "invalid pairing" };
                assert!(error.contains(reason), "{error}");
                assert!(asked.map_or(!error.contains("quiet time"), |words| error.contains(words)), "{error}");
            }
        }
    }
}

/// `MAN-51`, `CNF-196`: the table itself is tested beside the reader.
#[test]
fn mainnet_names_what_is_wrong_with_an_escape_wallet() {
    let fixture = Fixture::new().mainnet();
    let sealed = fixture.sealed("vault");
    let keys: Vec<_> = fixture.members.iter().map(|(key, _)| key).collect();
    let good = fixture.spec["escape_descriptor"].as_str().unwrap();
    for (bad, alone, early) in [
        (good.replace("multi(2,", "multi(1,"), true, false),
        (good.replace("older(2016)", "older(2015)"), false, true),
        (good.replace("older(2016)", "older(65536)").replace("multi(2,", "multi(1,"), true, true),
    ] {
        let mut spec = fixture.spec.clone();
        spec["escape_descriptor"] = json!(bad);
        let refused = support::validate_input(&spec.to_string()).unwrap_err();
        let (mut manifest, mut config) = support::unsigned(&fixture.spec, fixture.bundles()).unwrap();
        manifest.escape_descriptor = canonical_destination(&bad, true).unwrap();
        manifest.manifest_hash = hex::encode(manifest.digest().unwrap());
        support::endorse(&mut manifest, &mut config, &keys);
        fs::write(sealed.join("manifest.json"), manifest.json()).unwrap();
        for refused in [refused, read_ceremony(&sealed).err().unwrap()] {
            assert!(refused.contains("mainnet refuses this escape wallet"), "{refused}");
            assert_eq!(refused.contains("one key alone can spend"), alone, "{refused}");
            assert_eq!(refused.contains("without a relative lock"), early, "{refused}");
        }
    }
}

#[test]
fn escape_independence_checks_later_cosigners_and_the_inclusive_range() {
    use policy_crypto::rev5::public_child;
    let mut fixture = Fixture::new();
    let extended = |point: [u8; 33], chain: [u8; 32]| {
        base58check_encode(&[&[4, 53, 135, 207][..], &[0; 9], &chain, &point].concat())
    };
    let fresh = |chain| extended(Key::generate().unwrap().public_key(), [chain; 32]);
    let parent = Key::generate().unwrap().public_key();
    let chain = [19; 32];
    let (first, xpub, third) = (fresh(20), extended(parent, chain), fresh(21));
    fixture.spec["escape_descriptor"] = json!(format!(
        "wsh(or_i(pk([11111111]{first}/*),and_v(v:pk([22222222]{xpub}/*),pk([33333333]{third}/1/*))))"
    ));
    fixture.spec["policy"]["max_derivation_index"] = json!(2);
    let child = |index| hex::encode(public_child(&parent, &chain, index).unwrap().0);
    fixture.spec["user_pubkey"] = json!(child(3));
    let (manifest, config) = support::unsigned(&fixture.spec, fixture.bundles()).unwrap();
    config.validate(false).unwrap();
    let record = independence::report(&manifest, &[]).unwrap();
    assert!(record.contains("scanned range 0..=2 on every branch"));
    assert!(record.contains(&format!("branch 0 index 2 {}", child(2))));
    assert!(record.contains("overall verdict PASS"));
    let update = |mut spec: Value, field: &str, value: Value| {
        spec[field] = value;
        let (manifest, config) = support::unsigned(&spec, fixture.bundles()).unwrap();
        assert!(independence::report(&manifest, &[]).is_err());
        assert!(config.validate(false).is_err());
    };
    update(fixture.spec.clone(), "user_pubkey", json!(child(2)));
    update(
        fixture.spec.clone(),
        "coordinator_auth_pubkey",
        json!(hex::encode(parent)),
    );
    update(
        fixture.spec.clone(),
        "hot_allowlist",
        json!([format!("wpkh({})", child(2))]),
    );
    let escape = fixture.spec["escape_descriptor"].as_str().unwrap();
    update(
        fixture.spec.clone(),
        "escape_descriptor",
        json!(escape.replace("22222222", "11111111")),
    );
    update(
        fixture.spec.clone(),
        "escape_descriptor",
        json!(escape.replace("[22222222]", "")),
    );
    // A key and its negation are one for whoever can sign.
    let negated = |mut point: [u8; 33]| {
        point[0] ^= 1;
        point
    };
    let second = public_child(&parent, &chain, 2).unwrap().0;
    update(fixture.spec.clone(), "user_pubkey", json!(hex::encode(negated(second))));
    // Two cosigners, each under its own fingerprint.
    let (point, chain) = public_child(&parent, &chain, 1).unwrap();
    let below = extended(point, chain);
    for (one, other) in [
        (format!("{xpub}/*"), format!("{xpub}/*")),
        (format!("{xpub}/*"), format!("{}/*", extended(negated(parent), [7; 32]))),
        (format!("{xpub}/1/*"), format!("{below}/*")),
        (format!("{xpub}/<0;1>/*"), format!("{below}/<4;5>/*")),
    ] {
        let pair = format!("wsh(sortedmulti(2,[44444444]{first}/*,[11111111]{one},[22222222]{other}))");
        update(fixture.spec.clone(), "escape_descriptor", json!(pair));
    }
    // The sets of these two do not meet, and the record says what that leaves open.
    fixture.spec["escape_descriptor"] =
        json!(format!("wsh(sortedmulti(2,[11111111]{xpub}/0/*,[22222222]{below}/*))"));
    let (manifest, config) = support::unsigned(&fixture.spec, fixture.bundles()).unwrap();
    config.validate(false).unwrap();
    let record = independence::report(&manifest, &[]).unwrap();
    assert!(record.contains("Whoever holds the parent's private key then holds both"));
}

#[test]
fn key_new_is_exclusive_and_the_coordinator_refuses_an_existing_output() {
    let fixture = Fixture::new();
    let binary = env!("CARGO_BIN_EXE_btc-policy-operator-rs");
    let path = fixture.root.join("auth.key");
    let output = Command::new(binary)
        .args(["key", "new", "--out"])
        .arg(&path)
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("bricks the Normal path"));
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let secret = zeroize::Zeroizing::new(fs::read(&path).unwrap());
    assert_eq!(secret.len(), 65);
    let link = fixture.root.join("linked.key");
    std::os::unix::fs::symlink(&path, &link).unwrap();
    for target in [&path, &link] {
        let output = Command::new(binary)
            .args(["key", "new", "--out"])
            .arg(target)
            .output()
            .unwrap();
        assert!(!output.status.success());
        let kept = zeroize::Zeroizing::new(fs::read(target).unwrap());
        assert!(secret.as_slice() == kept.as_slice());
    }
    let output = Command::new(binary)
        .args(["setup", "--key"])
        .arg(&path)
        .arg("--input")
        .arg(fixture.root.join("missing.json"))
        .arg("--out")
        .arg(&fixture.root)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("--out exists already"));
}

#[test]
fn a_signal_before_setup_can_start_reports_that_no_guardian_started() {
    use rustix::process::{kill_process, Pid, Signal};
    use std::io::{BufRead, BufReader, Read};

    for signal in [Signal::INT, Signal::TERM] {
        let fixture = Fixture::new();
        let binary = env!("CARGO_BIN_EXE_btc-policy-operator-rs");
        let credential = fixture.root.join("key");
        let key = Command::new(binary)
            .args(["key", "new", "--out"])
            .arg(&credential)
            .output()
            .unwrap();
        assert!(key.status.success());
        let public = String::from_utf8(key.stdout).unwrap();
        let mut spec = fixture.spec.clone();
        spec["coordinator_auth_pubkey"] = json!(public.trim().strip_prefix("pubkey ").unwrap());
        let input = fixture.root.join("input.json");
        fs::write(&input, spec.to_string()).unwrap();
        let out = fixture.root.join("vault");
        let mut setup = Command::new(binary)
            .arg("setup")
            .arg("--key")
            .arg(credential)
            .arg("--input")
            .arg(input)
            .arg("--out")
            .arg(&out)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stderr = BufReader::new(setup.stderr.take().unwrap());
        let mut line = String::new();
        while !line.contains("to confirm:") {
            line.clear();
            assert_ne!(
                stderr.read_line(&mut line).unwrap(),
                0,
                "the timelock was not shown"
            );
        }
        kill_process(Pid::from_child(&setup), signal).unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(6);
        let status = loop {
            if let Some(status) = setup.try_wait().unwrap() {
                break status;
            }
            if std::time::Instant::now() >= deadline {
                setup.kill().unwrap();
                setup.wait().unwrap();
                panic!("setup did not leave its input prompt after the signal");
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        };
        assert_eq!(status.code(), Some(1));
        let mut messages = String::new();
        stderr.read_to_string(&mut messages).unwrap();
        assert!(messages.contains("No guardian was started."), "{messages}");
        assert!(messages.contains("setup was interrupted"), "{messages}");
        assert!(!out.exists());
    }
}

#[test]
fn a_read_credential_output_requires_the_same_parent_checks_as_the_set() {
    let fixture = Fixture::new();
    let parent = fixture.root.join("shared");
    fs::create_dir(&parent).unwrap();
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o770)).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_btc-policy-operator-rs"))
        .args(["setup", "--allow-shared-parent", "--key"])
        .arg(fixture.root.join("unused.key"))
        .arg("--out")
        .arg(fixture.root.join("vault"))
        .arg("--read-credential-out")
        .arg(parent.join("credentials"))
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("must be yours, closed to other writers"));
}
