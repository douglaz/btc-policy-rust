//! Revision-five ceremony rules, from the ceremony input to the check of a backup.

use policy_btc::descriptor::base58check_encode;
use policy_crypto::rev5::{public_child, random, Key};
use policy_crypto::secp256k1::sha256;
use policy_fed::rev5::{read_ceremony, GuardianConfig, Manifest};
use policy_operator::rev5::{assemble, check_backup, seal};
use serde_json::{json, Value};
use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

const EXACT: u64 = 9_007_199_254_740_991;
const OPERATOR_KEY: &str = "86c329d533c54843354039bb4806ed65d9ba29b4378b2601758e34ea61c634f9";

fn point(key: &Key) -> String {
    hex::encode(key.public_key())
}

fn stranger() -> String {
    point(&Key::generate().unwrap())
}

/// A test-network extended public key, with its public key and chain code.
struct Extended {
    text: String,
    point: [u8; 33],
    chain: [u8; 32],
}

impl Extended {
    fn new() -> Self {
        let (point, chain) = (Key::generate().unwrap().public_key(), random().unwrap());
        let mut bytes = vec![4, 53, 135, 207];
        bytes.extend([0; 9]);
        bytes.extend(chain);
        bytes.extend(point);
        Self {
            text: base58check_encode(&bytes),
            point,
            chain,
        }
    }

    fn child(&self, index: u32) -> String {
        hex::encode(public_child(&self.point, &self.chain, index).unwrap().0)
    }
}

struct Ceremony {
    root: PathBuf,
    members: Vec<Key>,
    /// The second cosigner of a two-key escape wallet.
    cosigner: Extended,
    spec: Value,
}

impl Drop for Ceremony {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

impl Ceremony {
    fn new() -> Self {
        let root =
            std::env::temp_dir().join(format!("ceremony-{}", hex::encode(random::<16>().unwrap())));
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, Permissions::from_mode(0o700)).unwrap();
        let mut members: Vec<_> = (0..3).map(|_| Key::generate().unwrap()).collect();
        members.sort_by_key(point);
        let guardians: Vec<_> = members
            .iter()
            .enumerate()
            .map(|(index, key)| {
                json!({
                    "signing_pubkey": point(key),
                    "channel_pubkey": point(&key.channel_key().unwrap()),
                    "endpoints": [format!("127.0.0.1:{}", 10_000 + index)],
                    "chain_backend": "127.0.0.1:18443",
                })
            })
            .collect();
        let cosigner = Extended::new();
        let escape = format!(
            "wsh(multi(2,[11111111]{}/*,[22222222]{}/*))",
            Extended::new().text,
            cosigner.text
        );
        let spec = json!({
            "network": "regtest", "user_pubkey": stranger(), "coordinator_auth_pubkey": stranger(),
            "recovery_pubkeys": [stranger(), stranger(), stranger()],
            "recovery_timelock": 0x0040_0004, "escape_descriptor": escape,
            "hot_allowlist": [format!("wpkh([33333333]{}/*)", Extended::new().text)],
            "guardians": guardians,
            "policy": {
                "max_msg_bytes": 1_048_576, "hot_max_per_tx": 100, "hot_max_per_window": 200,
                "hot_window_secs": 3600, "max_derivation_index": 2, "escape_feerate_floor": 1,
                "escape_coverage_pct": 95, "policy_version": 1, "refresh_min_interval_secs": 3600,
                "refresh_max_feerate": 100, "hold_secs": 15, "max_commitment_age_secs": 600,
            },
        });
        Self {
            root,
            members,
            cosigner,
            spec,
        }
    }

    fn routable(mut self) -> Self {
        for index in 0..3 {
            self.spec["guardians"][index]["endpoints"] =
                json!([format!("192.0.2.{}:9000", index + 1)]);
        }
        self
    }

    fn assemble(&self, spec: &str, name: &str) -> Result<PathBuf, String> {
        let (input, out) = (self.root.join("input.json"), self.root.join(name));
        fs::write(&input, spec).unwrap();
        assemble(&input, &out).map(|()| out)
    }

    fn endorse(&self, assembly: &Path) {
        self.endorse_changed(assembly, |_| ());
    }

    /// Endorse the assembled manifest after a change, as guardians that skip every check would.
    fn endorse_changed(&self, assembly: &Path, change: impl Fn(&mut Manifest)) {
        let text = fs::read_to_string(assembly.join("manifest.json")).unwrap();
        let mut manifest: Manifest = serde_json::from_str(&text).unwrap();
        change(&mut manifest);
        manifest.manifest_hash = hex::encode(manifest.digest().unwrap());
        for (member, key) in manifest.nodes.iter().zip(&self.members) {
            let digest = manifest.endorsement_digest(member).unwrap();
            let signature = hex::encode(key.sign(&digest).unwrap());
            let name = format!("endorsement-{}.txt", member.node_id);
            fs::write(assembly.join(name), signature + "\n").unwrap();
        }
    }

    fn sealed(&self, name: &str) -> PathBuf {
        let assembly = self.assemble(&self.spec.to_string(), name).unwrap();
        self.endorse(&assembly);
        seal(&assembly).unwrap();
        assembly.join("sealed")
    }

    /// Give the changed input to `ceremony assemble`, and to `ceremony seal` as an edit of the
    /// `ceremony.json` that `assemble` wrote. Both must refuse it for this reason and write nothing.
    fn refuses(&self, input: &str, reason: &str) {
        let refused = self.assemble(input, "refused").unwrap_err();
        assert!(refused.contains(reason), "assemble: {refused}: {reason}");
        assert!(!self.root.join("refused").exists());

        let assembly = self.root.join("edited");
        if !assembly.exists() {
            self.assemble(&self.spec.to_string(), "edited").unwrap();
            self.endorse(&assembly);
        }
        fs::write(assembly.join("ceremony.json"), input).unwrap();
        let before = names(&assembly);
        let refused = seal(&assembly).unwrap_err();
        assert!(refused.contains(reason), "seal: {refused}: {reason}");
        assert_eq!(names(&assembly), before);
    }

    fn refuses_change(&self, change: impl Fn(&mut Value), reason: &str) {
        let mut spec = self.spec.clone();
        change(&mut spec);
        self.refuses(&spec.to_string(), reason);
    }

    fn accepts_change(&self, change: impl Fn(&mut Value)) {
        let mut spec = self.spec.clone();
        change(&mut spec);
        let out = self.assemble(&spec.to_string(), "accepted").unwrap();
        fs::remove_dir_all(out).unwrap();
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

#[test]
fn the_published_input_gives_the_published_template() {
    let root = Ceremony::new();
    let input = include_str!("data/ceremony.json");
    let out = root.assemble(input, "published").unwrap();
    let read = |name: &str| fs::read_to_string(out.join(name)).unwrap();
    assert_eq!(
        read("node-2.unsigned.toml"),
        include_str!("data/node-2.unsigned.toml")
    );
    assert_eq!(
        read("manifest-hash.txt").trim(),
        "f07b8d1bc57f4b8c50da90d928480b57c1b65ff780d53dd6909c2b1b68575a0d"
    );
    assert_eq!(read("ceremony.json"), input);

    let record = read("independence.txt");
    for index in 0..3 {
        assert!(record.contains(&format!("\nescape cosigner {index} [")));
    }
    assert_eq!(record.matches("  verdict PASS\n").count(), 3);
    // Three cosigners and one Hot key, each supplied once and derived at 0 to 1000.
    assert_eq!(record.matches("  supplied ").count(), 4);
    assert_eq!(record.matches("  branch 0 index ").count(), 4 * 1001);
}

#[test]
fn the_independence_record_belongs_to_the_assembly_only() {
    let ceremony = Ceremony::new();
    let assembly = ceremony.sealed("assembly").with_file_name("");
    let record = fs::read_to_string(assembly.join("independence.txt")).unwrap();
    let spec = &ceremony.spec;
    let text = |value: &Value| value.as_str().unwrap().to_owned();
    let mut lines = vec![
        format!("  user {}", text(&spec["user_pubkey"])),
        format!(
            "  coordinator auth {}",
            text(&spec["coordinator_auth_pubkey"])
        ),
        "scanned range 0..=2 on every branch, both ends included".into(),
        format!("escape cosigner 1 [22222222]{}/*", ceremony.cosigner.text),
        "  master fingerprint 22222222".into(),
        "  branches 1".into(),
        format!("  supplied {}", hex::encode(ceremony.cosigner.point)),
        format!("  branch 0 index 2 {}", ceremony.cosigner.child(2)),
        "overall verdict PASS".into(),
    ];
    for index in 0..3 {
        let recovery = text(&spec["recovery_pubkeys"][index]);
        lines.push(format!("  recovery {index} {recovery}"));
        lines.push(format!(
            "  node {index} {}",
            point(&ceremony.members[index])
        ));
    }
    for line in lines {
        assert!(record.lines().any(|found| found == line), "{line}");
    }
    assert!(record.contains("does not claim seed independence"));
    assert!(record.contains("does not claim that two devices are separate"));

    let sealed = assembly.join("sealed");
    let mut expected = vec![
        "backup-index.json",
        "coordinator-auth.pubkey",
        "descriptor-backup.json",
        "descriptor.txt",
        "manifest-hash.txt",
        "manifest.json",
        "node-0.toml",
        "node-1.toml",
        "node-2.toml",
        "wallet-id.txt",
    ];
    assert_eq!(names(&sealed), expected);
    fs::write(sealed.join("independence.txt"), &record).unwrap();
    assert!(check_backup(&sealed).err().unwrap().contains("unexpected"));

    expected.retain(|name| *name != "backup-index.json" && *name != "descriptor-backup.json");
    let mut assembled: Vec<_> = expected
        .iter()
        .map(|name| name.replace(".toml", ".unsigned.toml"))
        .chain(["ceremony.json".into(), "independence.txt".into()])
        .chain((0..3).map(|id| format!("endorsement-{id}.txt")))
        .chain(["sealed".into()])
        .collect();
    assembled.sort();
    assert_eq!(names(&assembly), assembled);
}

#[test]
fn a_cosigner_that_shares_a_key_or_fingerprint_is_refused() {
    let ceremony = Ceremony::new();
    let cosigner = &ceremony.cosigner;
    let shares = "escape cosigner 1 shares a public key with ";
    let last = cosigner.child(2);
    ceremony.accepts_change(|spec| spec["user_pubkey"] = json!(cosigner.child(3)));

    let assembles = |change: &dyn Fn(&mut Value)| {
        let mut spec = ceremony.spec.clone();
        change(&mut spec);
        ceremony.assemble(&spec.to_string(), "refused").unwrap_err()
    };
    let refused = assembles(&|spec| spec["user_pubkey"] = json!(last));
    assert_eq!(refused, format!("{shares}user"));
    let ancestor = hex::encode(cosigner.point);
    let refused = assembles(&|spec| spec["recovery_pubkeys"][1] = json!(ancestor));
    assert_eq!(refused, format!("{shares}recovery 1"));
    let refused = assembles(&|spec| spec["coordinator_auth_pubkey"] = json!(cosigner.child(0)));
    assert_eq!(refused, format!("{shares}coordinator auth"));
    let refused = assembles(&|spec| spec["hot_allowlist"] = json!([format!("wpkh({last})")]));
    assert_eq!(refused, format!("{shares}hot 0 key 0"));
    let refused = assembles(&|spec| {
        spec["hot_allowlist"] = json!([format!("wpkh([22222222/1]{}/*)", Extended::new().text)]);
    });
    assert!(refused.contains("escape cosigner 1 shares a master fingerprint with hot 0 key 0"));
    let refused = assembles(&|spec| {
        let text = spec["escape_descriptor"].as_str().unwrap().to_owned();
        spec["escape_descriptor"] = json!(text.replace("[22222222]", "[11111111]"));
    });
    assert!(
        refused.contains("escape cosigner 1 shares a master fingerprint with escape cosigner 0")
    );
    let refused = assembles(&|spec| {
        let text = spec["escape_descriptor"].as_str().unwrap().to_owned();
        spec["escape_descriptor"] = json!(text.replace("[22222222]", ""));
    });
    assert!(refused.contains("escape cosigner 1 is not a ranged extended public key"));
    ceremony.refuses_change(
        |spec| spec["hot_allowlist"] = json!([spec["escape_descriptor"]]),
        "Hot allowlist repeats the escape descriptor",
    );
}

#[test]
fn the_coordinator_key_differs_from_every_other_role() {
    let ceremony = Ceremony::new();
    let assembly = ceremony
        .assemble(&ceremony.spec.to_string(), "edited")
        .unwrap();
    let mut roles = vec![("/user_pubkey".to_owned(), "vault role")];
    for index in 0..3 {
        roles.push((format!("/recovery_pubkeys/{index}"), "vault role"));
        roles.push((format!("/guardians/{index}/signing_pubkey"), "vault role"));
        let channel = format!("/guardians/{index}/channel_pubkey");
        roles.push((channel, "manifest member mismatch"));
    }
    for (role, reason) in roles {
        let taken = ceremony.spec.pointer(&role).unwrap().clone();
        ceremony.endorse_changed(&assembly, |manifest| {
            manifest.coordinator_auth_pubkey = taken.as_str().unwrap().into();
        });
        ceremony.refuses_change(
            |spec| spec["coordinator_auth_pubkey"] = taken.clone(),
            reason,
        );
    }
}

#[test]
fn a_chain_backend_has_one_text() {
    let ceremony = Ceremony::new();
    for text in [
        "192.0.2.1:1",
        "0.0.0.0:65535",
        "[::1]:18443",
        "[2001:db8::1]:8332",
        "[2001:db8:0:1:1:1:1:1]:8332",
        "[::ffff:192.0.2.1]:8332",
    ] {
        ceremony.accepts_change(|spec| spec["guardians"][1]["chain_backend"] = json!(text));
    }
    for text in [
        "",
        "bitcoind:8332",
        "localhost:8332",
        "127.0.0.1",
        "127.0.0.1:",
        "127.0.0.1:0",
        "127.0.0.1:08332",
        "127.0.0.1:+8332",
        "127.0.0.1:65536",
        "127.0.0.01:8332",
        "127.1:8332",
        " 127.0.0.1:8332",
        "127.0.0.1:8332\n",
        "a\nb",
        "::1:8332",
        "[2001:DB8::1]:8332",
        "[2001:db8:0:0:0:0:0:1]:8332",
        "[2001:db8::1:1:1:1:1]:8332",
        "[::ffff:c000:201]:8332",
        "[::192.0.2.1]:8332",
        "[fe80::1%2]:8332",
        "[fe80::1%0]:8332",
    ] {
        ceremony.refuses_change(
            |spec| spec["guardians"][1]["chain_backend"] = json!(text),
            "node-1",
        );
    }
}

#[test]
fn each_timing_relation_holds_at_both_ceremony_steps() {
    let ceremony = Ceremony::new();
    let set = |changes: &'static [(&'static str, u64)]| {
        move |spec: &mut Value| {
            for (name, value) in changes {
                spec["policy"][*name] = json!(value);
            }
        }
    };
    // The largest admitted value of each relation, then the first refused one. The commitment age
    // is 600 seconds and the default slack is 180.
    for (accepted, refused, reason) in [
        (
            set(&[("hold_secs", 420)]),
            set(&[("hold_secs", 421)]),
            "together must not exceed",
        ),
        (
            set(&[("hold_secs", 15), ("combine_slack_secs", 585)]),
            set(&[("hold_secs", 600), ("combine_slack_secs", 20)]),
            "hold_secs must be below",
        ),
        (
            set(&[("combine_slack_secs", 20)]),
            set(&[("combine_slack_secs", 19)]),
            "at least 20",
        ),
        (
            set(&[("max_commitment_age_secs", 3600)]),
            set(&[("max_commitment_age_secs", 3601)]),
            "must not exceed hot_window_secs",
        ),
        (
            set(&[("epsilon_secs", 600)]),
            set(&[("epsilon_secs", 601)]),
            "epsilon_secs must not",
        ),
        (
            set(&[("duress_delay_secs", 600)]),
            set(&[("duress_delay_secs", 601)]),
            "duress_delay_secs must not",
        ),
        (
            set(&[("delivery_horizon_secs", 599)]),
            set(&[("delivery_horizon_secs", 600)]),
            "delivery_horizon_secs must be",
        ),
        (
            set(&[("delivery_horizon_secs", 1)]),
            set(&[("delivery_horizon_secs", 0)]),
            "delivery_horizon_secs must be",
        ),
    ] {
        ceremony.accepts_change(accepted);
        ceremony.refuses_change(refused, reason);
    }
    // An escape operator needs an export window that is not empty.
    let operator = |horizon: u64| {
        move |spec: &mut Value| {
            spec["escape_operator"] = json!({"recipient": 1, "endpoint": "127.0.0.1:7000"});
            spec["policy"]["delivery_horizon_secs"] = json!(horizon);
        }
    };
    ceremony.accepts_change(operator(179));
    ceremony.refuses_change(operator(180), "delivery_horizon_secs below");
    ceremony.refuses_change(
        |spec| spec["pin_attempt_budget"] = json!({"max_attempts": 1025}),
        "pin_attempt_budget",
    );
}

#[test]
fn the_operator_key_is_checked_before_a_template_is_written() {
    let ceremony = Ceremony::new();
    let operator = |endpoint: &str, key: Option<&str>| {
        let mut table = json!({"recipient": 4_294_967_295u32, "endpoint": endpoint});
        if let Some(key) = key {
            table["tls_pubkey_hex"] = json!(key);
        }
        move |spec: &mut Value| spec["escape_operator"] = table.clone()
    };
    let routable = "operator.example:7000";
    ceremony.accepts_change(operator("127.0.0.1:7000", None));
    ceremony.accepts_change(operator(routable, Some(OPERATOR_KEY)));
    let upper = OPERATOR_KEY.to_uppercase();
    let hex = "64 lowercase hex characters";
    let no_point = format!("02{}", "00".repeat(31));
    for (endpoint, key, reason) in [
        (routable, None, "exactly on a routable endpoint"),
        (
            "127.0.0.1:7000",
            Some(OPERATOR_KEY),
            "exactly on a routable endpoint",
        ),
        (routable, Some(upper.as_str()), hex),
        (routable, Some(&OPERATOR_KEY[..62]), hex),
        (routable, Some(&OPERATOR_KEY[..63]), hex),
        (routable, Some(""), hex),
        (routable, Some("zz"), hex),
        (routable, Some(&no_point), "not an Ed25519 public key"),
        (
            routable,
            Some(&no_point.replace('2', "0")),
            "not an Ed25519 public key",
        ),
        ("127.0.0.2:7000", Some(OPERATOR_KEY), "not a pinned form"),
        (
            "operator.example:0",
            Some(OPERATOR_KEY),
            "not a pinned form",
        ),
    ] {
        ceremony.refuses_change(operator(endpoint, key), reason);
    }
}

#[test]
fn routable_tables_and_addresses_need_the_routable_form() {
    let loopback = Ceremony::new();
    loopback.refuses_change(|spec| spec["read_auth"] = json!(true), "routable endpoints");
    let listens = |text: &'static str| {
        move |spec: &mut Value| spec["guardians"][2]["listen_addr"] = json!(text)
    };
    loopback.refuses_change(listens("0.0.0.0:10002"), "routable endpoints");
    let routable = Ceremony::new().routable();
    routable.accepts_change(|spec| spec["read_auth"] = json!(true));
    routable.accepts_change(listens("[::]:9000"));
    for text in ["0.0.0.0:9001", "guardian.example:9000", "127.0.0.1:9000"] {
        routable.refuses_change(listens(text), "listen_addr must name");
    }
}

#[test]
fn ceremony_json_follows_the_strict_profile() {
    let ceremony = Ceremony::new();
    let spec = ceremony.spec.to_string();
    let policy = |name: &'static str, value: u64| {
        move |spec: &mut Value| spec["policy"][name] = json!(value)
    };
    for name in [
        "hot_max_per_window",
        "hot_window_secs",
        "refresh_min_interval_secs",
        "refresh_max_feerate",
        "escape_feerate_floor",
        "max_msg_bytes",
    ] {
        ceremony.accepts_change(policy(name, EXACT));
        ceremony.refuses_change(policy(name, EXACT + 1), "exact JSON range");
    }
    let number = "\"hot_max_per_tx\":100";
    for text in [
        spec.replace(number, "\"hot_max_per_tx\":100.0"),
        spec.replace(number, "\"hot_max_per_tx\":1e2"),
    ] {
        ceremony.refuses(&text, "fraction or exponent");
    }
    for text in [
        spec.replace(number, &format!("{number},{number}")),
        spec.replacen("{", "{\"network\":\"regtest\",", 1),
    ] {
        ceremony.refuses(&text, "duplicate name");
    }
    let zero = spec.replace("\"max_derivation_index\":2", "\"max_derivation_index\":-0");
    let assembled = ceremony.assemble(&zero, "signed-zero").unwrap();
    ceremony.endorse(&assembled);
    seal(&assembled).unwrap();
    let manifest = fs::read_to_string(assembled.join("sealed/manifest.json")).unwrap();
    assert!(manifest.contains("\"max_derivation_index\": 0"));
    ceremony.refuses_change(|spec| spec["policy"]["note"] = json!(1), "unknown field");
    let input = ceremony.root.join("bytes.json");
    fs::write(&input, [b"{\"network\":\"", &[0xff][..], b"\"}"].concat()).unwrap();
    let refused = assemble(&input, &ceremony.root.join("bytes")).unwrap_err();
    assert_eq!(refused, "artifact is not UTF-8");
}

#[test]
fn a_guardian_applies_the_integer_bound_to_its_toml() {
    let mut ceremony = Ceremony::new();
    ceremony.spec["policy"]["hot_max_per_window"] = json!(EXACT);
    let sealed = ceremony.sealed("assembly");
    let text = fs::read_to_string(sealed.join("node-0.toml")).unwrap();
    let validate = |text: &str| {
        let manifest = GuardianConfig::parse(text).unwrap().manifest().unwrap();
        manifest.validate(true).map(|_| ())
    };
    assert_eq!(validate(&text), Ok(()));
    let above = text.replace(&EXACT.to_string(), &(EXACT + 1).to_string());
    assert_eq!(
        validate(&above),
        Err("sealed integer is above 2^53 - 1".into())
    );
    // The offline readers apply the same bound to the JSON manifest.
    let manifest = fs::read_to_string(sealed.join("manifest.json")).unwrap();
    fs::write(sealed.join("manifest.json"), format!("\u{b}{manifest}")).unwrap();
    assert!(read_ceremony(&sealed).is_err());
    let above = manifest.replace(&EXACT.to_string(), &(EXACT + 1).to_string());
    fs::write(sealed.join("manifest.json"), above).unwrap();
    let refused = read_ceremony(&sealed).err().unwrap();
    assert!(refused.contains("exact JSON range"));
}

#[test]
fn size_limits_bind_what_the_ceremony_reads_and_writes() {
    let ceremony = Ceremony::new();
    let spec = ceremony.spec.to_string();
    let padded = |size: usize| format!("{spec}{}", " ".repeat(size - spec.len()));
    ceremony.assemble(&padded(262_144), "full").unwrap();
    ceremony.refuses(&padded(262_145), "size limit of 262144 bytes");
    // An input within its limit can still ask for a manifest that is over its own.
    let mut large = ceremony.spec.clone();
    large["guardians"][0]["endpoints"] = ["127.0.0.1:10000".to_owned()]
        .into_iter()
        .chain((10_100..17_000).map(|port| format!("127.0.0.1:{port}")))
        .collect();
    let refused = ceremony.assemble(&large.to_string(), "large").unwrap_err();
    assert_eq!(refused, "manifest.json would exceed its size limit");

    let sealed = ceremony.sealed("assembly");
    for (name, limit) in [
        ("manifest.json", 131_072),
        ("wallet-id.txt", 256),
        ("node-1.toml", 262_144),
        ("backup-index.json", 16_384),
    ] {
        let path = sealed.join(name);
        let text = fs::read_to_string(&path).unwrap();
        fs::write(
            &path,
            format!("{text}{}", " ".repeat(limit + 1 - text.len())),
        )
        .unwrap();
        assert_eq!(
            check_backup(&sealed).err().unwrap(),
            format!("{name}: artifact exceeds its size limit of {limit} bytes")
        );
        fs::write(&path, text).unwrap();
    }
    check_backup(&sealed).unwrap();
    // A sibling and the index each pass with whitespace up to the limit.
    let id = fs::read_to_string(sealed.join("wallet-id.txt")).unwrap();
    replace(&sealed, "wallet-id.txt", &format!("{id:<256}"));
    check_backup(&sealed).unwrap();
}

#[test]
fn a_backup_holds_the_canonical_template_of_each_node() {
    let mut ceremony = Ceremony::new().routable();
    ceremony.spec["read_auth"] = json!(true);
    ceremony.spec["escape_operator"] = json!({
        "recipient": 1, "endpoint": "operator.example:7000", "tls_pubkey_hex": OPERATOR_KEY,
    });
    ceremony.spec["policy"]["combine_slack_secs"] = json!(200);
    let sealed = ceremony.sealed("assembly");
    check_backup(&sealed).unwrap();
    let name = "node-1.toml";
    let text = fs::read_to_string(sealed.join(name)).unwrap();
    let other = fs::read_to_string(sealed.join("node-2.toml")).unwrap();
    let unsigned = fs::read_to_string(sealed.with_file_name("node-1.unsigned.toml")).unwrap();
    ceremony.spec["policy"]["policy_version"] = json!(2);
    let next = fs::read_to_string(ceremony.sealed("next").join(name)).unwrap();

    let edit = |from: &str, to: &str| {
        assert!(text.contains(from), "{from}");
        text.replacen(from, to, 1)
    };
    let canonical = "template is not in its canonical text";
    let differs = "template differs from the manifest";
    let secret = "template holds a value in place of a credential placeholder";
    let backend = "chain backend address";
    let (allowed, listed) = text.split_once("allowlist = [").unwrap();
    let (list, rest) = listed.split_once("]\n").unwrap();
    let (hot, escape) = list.split_once("\", \"").unwrap();
    let swapped = format!("{allowed}allowlist = [\"{escape}, {hot}\"]\n{rest}");
    for (changed, reason) in [
        (String::new(), "invalid guardian TOML"),
        (text.replace('\n', "\r\n"), canonical),
        (edit("\n", "\r\n"), canonical),
        (format!("\u{feff}{text}"), canonical),
        (format!("{text}\n"), canonical),
        (text.trim_end().to_owned(), canonical),
        (format!("{text}# note\n"), canonical),
        (edit("policy_version = 1", "policy_version = 0x1"), canonical),
        (edit("policy_version = 1", "policy_version = +1"), canonical),
        (edit("policy_version = 1", "policy_version  = 1"), canonical),
        (edit("network = \"regtest\"", "network = 'regtest'"), canonical),
        (edit("network = \"regtest\"", "network = \"\\u0072egtest\""), canonical),
        (
            edit("network = \"regtest\"\npolicy_version = 1\n", "policy_version = 1\nnetwork = \"regtest\"\n"),
            canonical,
        ),
        (
            edit("\n[read_auth]\nbearer_hex = \"REPLACE-ON-THE-GUARDIAN:64-hex-read-credential\"\n", "")
                .replacen(
                    "listen_port",
                    "read_auth = {bearer_hex = \"REPLACE-ON-THE-GUARDIAN:64-hex-read-credential\"}\nlisten_port",
                    1,
                ),
            canonical,
        ),
        (other, differs),
        (unsigned, differs),
        (next, differs),
        (swapped, differs),
        (edit("listen_port = 9000", "listen_port = 9001"), differs),
        (
            edit("REPLACE-ON-THE-GUARDIAN:base64-of-rpcuser:rpcpassword", "dXNlcjpwYXNz"),
            secret,
        ),
        (edit("REPLACE-ON-THE-GUARDIAN:64-hex-read-credential", &"5a".repeat(32)), secret),
        (
            edit("REPLACE-ON-THE-GUARDIAN:64-hex-shared-with-the-escape-wallet", &"5a".repeat(32)),
            secret,
        ),
        (edit("127.0.0.1:18443", "127.0.0.1:018443"), backend),
        (edit("127.0.0.1:18443", "localhost:18443"), backend),
        (edit("combine_slack_secs = 200", "combine_slack_secs = 19"), "at least 20"),
        (
            edit("combine_slack_secs = 200", "combine_slack_secs = 60"),
            "delivery_horizon_secs below",
        ),
        (edit(OPERATOR_KEY, &OPERATOR_KEY.to_uppercase()), "tls_pubkey_hex"),
        (edit("max_attempts = 5", "max_attempts = 0"), "pin_attempt_budget"),
        (
            edit("listen_port = 9000\n", "listen_port = 9000\nlisten_addr = \"0.0.0.0:9001\"\n"),
            "listen_addr must name",
        ),
    ] {
        replace(&sealed, name, &changed);
        let refused = check_backup(&sealed).err().unwrap_or_default();
        assert!(
            refused.starts_with("node-1.toml: ") && refused.contains(reason),
            "{refused}: {reason}"
        );
    }
    replace(&sealed, name, &text);
    check_backup(&sealed).unwrap();
}

#[test]
fn the_backup_index_is_closed() {
    let ceremony = Ceremony::new();
    let sealed = ceremony.sealed("assembly");
    let path = sealed.join("backup-index.json");
    let original = fs::read_to_string(&path).unwrap();
    let refused = |text: &str| {
        fs::write(&path, text).unwrap();
        check_backup(&sealed).err().unwrap_or_default()
    };
    let changed = |change: &dyn Fn(&mut Value)| {
        let mut index: Value = serde_json::from_str(&original).unwrap();
        change(&mut index);
        refused(&index.to_string())
    };
    assert!(changed(&|index| index["note"] = json!(1)).contains("unknown field"));
    assert!(changed(&|index| index["generation"] = json!("00".repeat(32))).contains("generation"));
    for name in [
        "backup-index.json",
        "independence.txt",
        "../ceremony.json",
        "",
    ] {
        let found = changed(&|index| index["files"][name] = json!("00".repeat(32)));
        assert!(found.contains("unknown file"), "{name:?}: {found}");
    }
    for name in ["node-3.toml", "node-x.toml", "node-3.toml.bak"] {
        let found = changed(&|index| index["files"][name] = json!("00".repeat(32)));
        assert!(found.contains("node-3.toml"), "{name:?}: {found}");
    }
    for name in ["descriptor.txt", "node-0.toml", "descriptor-backup.json"] {
        let found = changed(&|index| {
            index["files"].as_object_mut().unwrap().remove(name);
        });
        assert!(
            found.contains("missing") || found.contains("unknown"),
            "{found}"
        );
        assert!(found.contains(name) || found.contains("node-"), "{found}");
    }
    let generation = original.lines().nth(1).unwrap();
    let first = original.lines().nth(3).unwrap();
    for line in [generation, first] {
        let found = refused(&original.replacen(line, &format!("{line}\n{line}"), 1));
        assert!(found.contains("duplicate name"), "{found}");
    }
    assert_eq!(refused(&original), "");
    let backup = fs::read_to_string(sealed.join("descriptor-backup.json")).unwrap();
    let line = backup.lines().nth(1).unwrap();
    let twice = backup.replacen(line, &format!("{line}\n{line}"), 1);
    replace(&sealed, "descriptor-backup.json", &twice);
    let found = check_backup(&sealed).err().unwrap();
    assert!(found.contains("descriptor-backup.json: duplicate name"));
}

#[test]
fn ceremony_output_is_owner_only_under_any_umask() {
    let ceremony = Ceremony::new();
    let input = ceremony.root.join("input.json");
    fs::write(&input, ceremony.spec.to_string()).unwrap();
    let run = |umask: &str, args: &[&str]| {
        let status = Command::new("sh")
            .args(["-c", "umask \"$1\"; shift; exec \"$@\"", "sh", umask])
            .arg(env!("CARGO_BIN_EXE_btc-policy-operator-rs"))
            .args(args)
            .output()
            .unwrap();
        assert!(status.status.success(), "{umask}: {status:?}");
    };
    let mode = |path: &Path| path.metadata().unwrap().permissions().mode() & 0o7777;
    for umask in ["000", "0777"] {
        let assembly = ceremony.root.join(format!("assembly-{umask}"));
        let folder = assembly.to_str().unwrap();
        let input = input.to_str().unwrap();
        run(
            umask,
            &["ceremony", "assemble", "--spec", input, "--out", folder],
        );
        let assembled = names(&assembly);
        ceremony.endorse(&assembly);
        run(umask, &["ceremony", "seal", "--assembly", folder]);
        let sealed = assembly.join("sealed");
        for (folder, files) in [(&assembly, assembled), (&sealed, names(&sealed))] {
            assert_eq!(mode(folder), 0o700);
            assert!(files.len() >= 10);
            for name in files {
                assert_eq!(mode(&folder.join(&name)), 0o600, "{umask} {name}");
            }
        }
        // A public file may carry any mode that lets its reader in.
        for name in names(&sealed) {
            fs::set_permissions(sealed.join(name), Permissions::from_mode(0o644)).unwrap();
        }
        fs::set_permissions(&sealed, Permissions::from_mode(0o755)).unwrap();
        run(umask, &["backup-verify-v2", sealed.to_str().unwrap()]);
    }
}
