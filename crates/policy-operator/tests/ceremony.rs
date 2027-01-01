//! Revision-five ceremony rules, from the ceremony input to the check of a backup.

use policy_btc::descriptor::{base58check_decode, base58check_encode};
use policy_btc::account::Account;
use policy_btc::rev5::Vault;
use policy_crypto::rev5::{child_mac, public_child, random, Key};
use policy_crypto::sha256;
use policy_fed::rev5::{read_ceremony, read_policy, verify_policy, GuardianConfig, Manifest, WALLET_POLICY};
use policy_operator::funding::deposit_address;
use policy_operator::rev5::{assemble, check_backup, seal};
use serde_json::{json, Value};
use std::fs::{self, Permissions};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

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
                "duress_delay_secs": 1,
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

    fn mainnet(mut self) -> Self {
        for place in ["/escape_descriptor", "/hot_allowlist/0"] {
            let descriptor = self.spec.pointer_mut(place).unwrap();
            *descriptor = json!(on_mainnet(descriptor.as_str().unwrap()));
        }
        self.spec["network"] = json!("bitcoin");
        self
    }

    /// The ceremony of one of `WIR-44`'s vaults, whose guardians draw the published parent secrets.
    fn published(vector: &Value) -> Self {
        let mut ceremony = Self::new();
        if vector["network"] == "bitcoin" {
            ceremony = ceremony.mainnet();
        }
        let text = |value: &Value| value.as_str().unwrap().to_owned();
        ceremony.members.clear();
        let mut guardians = Vec::new();
        for (index, guardian) in vector["guardians"].as_array().unwrap().iter().enumerate() {
            let draw = || Key::from_hex(text(&guardian["parent_secret"]).as_bytes());
            let (key, parent) = Key::guardian(draw, child_mac).unwrap();
            assert_eq!((point(&key), hex::encode(parent)), (text(&guardian["signing_pubkey"]), text(&guardian["parent_pubkey"])));
            guardians.push(json!({
                "signing_pubkey": point(&key),
                "parent_pubkey": hex::encode(parent),
                "channel_pubkey": point(&key.channel_key().unwrap()),
                "endpoints": [format!("127.0.0.1:{}", 10_000 + index)],
                "chain_backend": "127.0.0.1:18443",
            }));
            ceremony.members.push(key);
        }
        ceremony.members.sort_by_key(point);
        let spec = ceremony.spec.as_object_mut().unwrap();
        spec.remove("user_pubkey");
        spec.remove("recovery_pubkeys");
        let recovery: Vec<_> = vector["recovery"].as_array().unwrap().iter().map(|key| &key["xpub"]).collect();
        spec.extend([
            ("network".into(), vector["network"].clone()),
            ("wallet_policy".into(), json!(true)),
            ("user_xpub".into(), vector["user"]["xpub"].clone()),
            ("recovery_xpubs".into(), json!(recovery)),
            ("recovery_timelock".into(), vector["recovery_timelock"].clone()),
            ("guardians".into(), json!(guardians)),
        ]);
        ceremony
    }

    /// Run the program's `ceremony assemble` under this umask and with this standard input.
    fn run_assemble(&self, umask: &str, flags: &[&str], typed: &str, out: &Path) -> (Option<i32>, String, String) {
        let input = self.root.join("run.json");
        fs::write(&input, self.spec.to_string()).unwrap();
        let mut run = Command::new("sh")
            .args(["-c", "umask \"$1\"; shift; exec \"$@\"", "sh", umask])
            .args([env!("CARGO_BIN_EXE_btc-policy-operator-rs"), "ceremony", "assemble", "--spec"])
            .args([&input, Path::new("--out"), out])
            .args(flags)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // A program that ends before it asks leaves a closed pipe.
        let _ = run.stdin.take().unwrap().write_all(typed.as_bytes());
        let output = run.wait_with_output().unwrap();
        let text = |bytes| String::from_utf8(bytes).unwrap();
        (output.status.code(), text(output.stdout), text(output.stderr))
    }

    fn assemble(&self, spec: &str, name: &str) -> Result<PathBuf, String> {
        let (input, out) = (self.root.join("input.json"), self.root.join(name));
        fs::write(&input, spec).unwrap();
        assemble(&input, &out, false, |_| Ok(())).map(|()| out)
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
        seal(&assembly, false).unwrap();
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
        let refused = seal(&assembly, false).unwrap_err();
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

fn vectors() -> Vec<Value> {
    serde_json::from_str(include_str!("data/wallet-policy.json")).unwrap()
}

/// `CNF-186`: from the public keys alone the ceremony seals `WIR-44`'s files. The option changes no other
/// file of the set, and the same definite keys without it seal none.
#[test]
fn the_published_vaults_seal_the_published_wallet_policies() {
    for vector in vectors() {
        let mut ceremony = Ceremony::published(&vector);
        let sealed = ceremony.sealed("with");
        let read = |name: &str| fs::read_to_string(sealed.join(name)).unwrap();
        assert_eq!(json!(read(WALLET_POLICY)), vector["wallet_policy_json"]);
        assert_eq!(json!(read("descriptor.txt").trim()), vector["vault_descriptor"]);
        assert_eq!(json!(read("wallet-id.txt").trim()), vector["wallet_id"]);
        let manifest = read_ceremony(&sealed).unwrap();
        assert_eq!(json!(deposit_address(&manifest).unwrap()), vector["address"]);
        let people = std::iter::once(&vector["user"]).chain(vector["recovery"].as_array().unwrap());
        for person in people.clone() {
            let account = Account::admit(person["xpub"].as_str().unwrap(), vector["network"] == "bitcoin");
            assert_eq!(json!(hex::encode(account.unwrap().derivation())), person["derivation"]);
        }
        assert!(!names(sealed.parent().unwrap()).contains(&WALLET_POLICY.into()));

        let keys: Vec<_> = people.map(|person| person["pubkey"].clone()).collect();
        let spec = ceremony.spec.as_object_mut().unwrap();
        for added in ["wallet_policy", "user_xpub", "recovery_xpubs"] {
            spec.remove(added);
        }
        spec.extend([("user_pubkey".into(), keys[0].clone()), ("recovery_pubkeys".into(), json!(keys[1..]))]);
        for guardian in ceremony.spec["guardians"].as_array_mut().unwrap() {
            guardian.as_object_mut().unwrap().remove("parent_pubkey");
        }
        let plain = ceremony.sealed("without");
        let mut expected = names(&sealed);
        expected.retain(|name| name != WALLET_POLICY);
        assert_eq!(names(&plain), expected);
        for name in expected.iter().filter(|name| *name != "backup-index.json") {
            assert_eq!(fs::read_to_string(plain.join(name)).unwrap(), read(name), "{name}");
        }
        // Each new member is refused without the option.
        ceremony.refuses_change(|spec| spec["user_xpub"] = vector["user"]["xpub"].clone(), "wallet_policy false refuses user_xpub");
        ceremony.refuses_change(|spec| spec["recovery_xpubs"] = json!([]), "wallet_policy false refuses recovery_xpubs");
        ceremony.refuses_change(
            |spec| spec["guardians"][1]["parent_pubkey"] = vector["guardians"][1]["parent_pubkey"].clone(),
            "wallet_policy false refuses guardians 1: parent_pubkey",
        );
    }
}

/// The text of an extended key after a change of its bytes.
fn altered(text: &str, change: impl Fn(&mut Vec<u8>)) -> String {
    let (origin, key) = text.rsplit_once(']').unwrap();
    let mut bytes = base58check_decode(key).unwrap();
    change(&mut bytes);
    format!("{origin}]{}", base58check_encode(&bytes))
}

/// The JSON pointer of every value in the ceremony input.
fn places(value: &Value, at: &str) -> Vec<String> {
    let below: Vec<(String, &Value)> = match value {
        Value::Object(members) => members.iter().map(|(name, value)| (name.clone(), value)).collect(),
        Value::Array(items) => items.iter().enumerate().map(|(index, value)| (index.to_string(), value)).collect(),
        _ => Vec::new(),
    };
    let below = below.into_iter().flat_map(|(name, value)| places(value, &format!("{at}/{name}")));
    std::iter::once(at.to_owned()).chain(below).collect()
}

/// `CNF-186` and `CNF-188`: what the ceremony refuses with the option, each alone.
#[test]
fn a_half_given_option_and_a_key_out_of_place_are_refused() {
    let vector = &vectors()[0];
    let mut ceremony = Ceremony::published(vector);
    let xpub = vector["user"]["xpub"].as_str().unwrap();
    let recovery = vector["recovery"][0]["xpub"].as_str().unwrap();
    let remove = |spec: &mut Value, name: &str| drop(spec.as_object_mut().unwrap().remove(name).unwrap());
    ceremony.refuses_change(|spec| remove(spec, "user_xpub"), "wallet_policy true requires user_xpub");
    ceremony.refuses_change(|spec| remove(spec, "recovery_xpubs"), "wallet_policy true requires recovery_xpubs");
    ceremony.refuses_change(|spec| remove(&mut spec["guardians"][1], "parent_pubkey"), "true requires guardians 1: parent_pubkey");
    // The place is the input's, whatever the order of the keys.
    for turned in [false, true] {
        ceremony.refuses_change(
            |spec| {
                let guardians = spec["guardians"].as_array_mut().unwrap();
                if turned {
                    guardians.reverse();
                }
                guardians[0]["parent_pubkey"] = guardians[1]["parent_pubkey"].clone();
            },
            "guardians 0: parent_pubkey: its /0/0 child",
        );
    }
    ceremony.refuses_change(|spec| drop(spec["recovery_xpubs"].as_array_mut().unwrap().pop()), "three keys");
    ceremony.refuses_change(|spec| spec["user_pubkey"] = vector["user"]["pubkey"].clone(), "true refuses user_pubkey");
    ceremony.refuses_change(|spec| spec["recovery_pubkeys"] = json!([]), "true refuses recovery_pubkeys");
    ceremony.refuses_change(|spec| remove(spec, "wallet_policy"), "wallet_policy false refuses user_xpub");
    ceremony.refuses_change(|spec| spec["wallet_policy"] = json!(null), "expected a boolean");
    ceremony.refuses_change(
        |spec| spec["guardians"][0]["parent_pubkey"] = vector["guardians"][1]["parent_pubkey"].clone(),
        "its /0/0 child is not the signing_pubkey",
    );
    let bare = xpub.rsplit_once(']').unwrap().1;
    let version = |bytes: [u8; 4]| altered(xpub, |key| key[..4].copy_from_slice(&bytes));
    for (text, reason) in [
        (version([0x04, 0x88, 0xad, 0xe4]), "not an extended public key of this network"),
        (version([0x04, 0x35, 0x87, 0xcf]), "not an extended public key of this network"),
        (version([0x04, 0xb2, 0x47, 0x46]), "not an extended public key of this network"),
        (format!("{}2", &xpub[..xpub.len() - 1]), "not a Base58Check key"),
        (vector["user"]["pubkey"].as_str().unwrap().into(), "not an extended public key with nothing after it"),
        (bare.into(), "its origin needs a fingerprint and a path"),
        (format!("[3442193e]{bare}"), "its origin needs a fingerprint and a path"),
        (altered(&xpub.replace("2']", "2]"), |key| key[9] = 0), "the last step of its origin's path is not hardened"),
        (altered(xpub, |key| key[4] = 3), "its depth or child number"),
        (altered(xpub, |key| key[12] = 3), "its depth or child number"),
        (format!("{xpub}/0"), "not an extended public key with nothing after it"),
        (format!("{xpub}/*"), "not an extended public key with nothing after it"),
    ] {
        ceremony.refuses_change(|spec| spec["user_xpub"] = json!(text), &format!("user_xpub: {reason}"));
        ceremony.refuses_change(|spec| spec["recovery_xpubs"][2] = json!(text), &format!("recovery_xpubs 2: {reason}"));
    }
    // A private key that is pasted in the place of any member, or as a member's name, is not repeated.
    let private = altered(xpub, |key| key[..4].copy_from_slice(&[0x04, 0x88, 0xad, 0xe4]));
    for place in places(&ceremony.spec, "") {
        let mut spec = ceremony.spec.clone();
        *spec.pointer_mut(&place).unwrap() = json!(private);
        let refused = ceremony.assemble(&spec.to_string(), "pasted").map_or_else(|reason| reason, |_| String::new());
        assert!(!refused.contains("prv"), "{place}: {refused}");
    }
    let mut spec = ceremony.spec.clone();
    spec[&private] = json!(1);
    let refused = ceremony.assemble(&spec.to_string(), "pasted").unwrap_err();
    assert!(refused.contains("expected one of") && !refused.contains("prv"), "{refused}");
    // Another spelling of the origin is the same key.
    let respelled = xpub.replace('\'', "h").replace("3442193e", "3442193E");
    ceremony.accepts_change(|spec| spec["user_xpub"] = json!(respelled));

    // The origins bind nothing, so a fingerprint can be given to a key at will.
    let mark = |text: &str, fingerprint: &str| format!("[{fingerprint}{}", &text[9..]);
    let shares = "shares a master fingerprint with";
    ceremony.refuses_change(|spec| spec["recovery_xpubs"][0] = json!(mark(recovery, "3442193e")), &format!("recovery 0 {shares} user"));
    ceremony.refuses_change(
        |spec| spec["recovery_xpubs"][0] = json!(mark(recovery, &vector["recovery"][1]["xpub"].as_str().unwrap()[1..9])),
        &format!("recovery 1 {shares} recovery 0"),
    );
    ceremony.refuses_change(|spec| spec["user_xpub"] = json!(mark(xpub, "11111111")), &format!("user {shares} escape cosigner 0"));
    ceremony.refuses_change(|spec| spec["recovery_xpubs"][0] = json!(mark(recovery, "33333333")), &format!("recovery 0 {shares} hot 0"));
    // These change what the guardians endorsed, so only `assemble` reaches the comparison.
    let refuses = |change: &dyn Fn(&mut Value), reason: &str| {
        let mut spec = ceremony.spec.clone();
        change(&mut spec);
        let refused = ceremony.assemble(&spec.to_string(), "refused").unwrap_err();
        assert!(refused.contains(reason), "{refused}: {reason}");
    };
    refuses(&|spec| spec["recovery_xpubs"][0] = spec["recovery_xpubs"][1].clone(), "invalid vault descriptor");
    for path in ["/*", "/0/*"] {
        let wallet = format!("wpkh([44444444]{bare}{path})");
        refuses(&|spec| spec["hot_allowlist"] = json!([wallet]), "hot 0 key 0 shares a public key with user");
        refuses(&|spec| spec["escape_descriptor"] = json!(wallet), "escape cosigner 0 shares a public key with user");
    }
    let parent = vector["guardians"][0]["parent_pubkey"].clone();
    refuses(&|spec| spec["coordinator_auth_pubkey"] = parent.clone(), "the coordinator auth key is a public key of node");

    ceremony.spec["user_xpub"] = json!(mark(xpub, "33333333"));
    let out = ceremony.assemble(&ceremony.spec.to_string(), "hot-user").unwrap();
    let record = fs::read_to_string(out.join("independence.txt")).unwrap();
    assert!(record.contains(&format!("user {shares} hot 0 key 0. That is allowed")), "{record}");
}

/// `CNF-187`: the check of the sealed file, by both readers of a whole set. The index is refreshed, so
/// that only the content can be refused.
#[test]
fn a_changed_wallet_policy_is_refused_and_binds_no_other_command() {
    let vector = &vectors()[0];
    let ceremony = Ceremony::published(vector);
    let sealed = ceremony.sealed("set");
    let text = vector["wallet_policy_json"].as_str().unwrap();
    let keys: Vec<String> = serde_json::from_str::<Value>(text).unwrap()["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|key| key.as_str().unwrap().to_owned())
        .collect();
    let verify = |folder: &Path| read_ceremony(folder).and_then(|manifest| verify_policy(folder, &manifest));
    let swap = |text: &str, first: &str, second: &str| text.replace(first, "\0").replace(second, first).replace('\0', second);
    let other = Account::guardian(Key::generate().unwrap().public_key(), true).unwrap().text;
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
        (text.replace(&keys[1], &altered(&keys[1], |key| key[13] ^= 1)), "key 1 is not written"),
        (text.replace(&keys[1], &altered(&keys[1], |key| key[4] = 1)), "key 1 is not written"),
        (text.replace(&keys[1], &keys[1].replace("/0]", "/1]")), "key 1 is not written"),
        (text.replace(&format!(",\"{}\"", keys[6]), ""), "it has 6 keys and the vault 7"),
        (text.replace("]}", "],\"name\":\"vault\"}"), "unknown field"),
        (format!("{{{},{}}}", &text[text.find("\"keys\"").unwrap()..text.len() - 1], &text[1..text.find(",\"keys\"").unwrap()]), "canonical"),
        (text.replace("\"keys\":", "\"keys\": "), "canonical"),
        (format!("{text}\n"), "canonical"),
        (text.replace("wsh", "\\u0077sh"), "canonical"),
        (text.replace("48'", "48h"), "key 0 is not written"),
        (text.replace("48'", &"9".repeat(16_384)), "size limit"),
    ] {
        assert_ne!(changed, text, "{reason}");
        replace(&sealed, WALLET_POLICY, &changed);
        for refused in [check_backup(&sealed, None).map(drop).unwrap_err(), verify(&sealed).unwrap_err()] {
            assert!(refused.starts_with("wallet-policy.json: ") && refused.contains(reason), "{refused}: {reason}");
        }
        // The commands that need nothing of the file still take the vault.
        read_ceremony(&sealed).unwrap();
    }
    // Nothing binds the fingerprint of a person's origin.
    replace(&sealed, WALLET_POLICY, &text.replace("3442193e", "3442193f"));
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
        read_policy(&sealed, &vault, manifest.network == "bitcoin", cold).map(|accounts| accounts.is_some())
    };
    assert!([false, true].map(lost).into_iter().all(|read| read.unwrap_err().contains("missing from the sealed set")));
    let path = sealed.join("backup-index.json");
    let whole = fs::read_to_string(&path).unwrap();
    fs::write(&path, format!("{whole:<16385}")).unwrap();
    assert!(lost(false).unwrap_err().contains("backup-index.json: artifact exceeds"));
    assert_eq!(lost(true), Ok(false));
    // The file without its index entry, and beside an index that cannot be read.
    fs::write(sealed.join(WALLET_POLICY), text).unwrap();
    assert!(verify(&sealed).unwrap_err().contains("backup-index.json: artifact exceeds"));
    assert_eq!(lost(true), Ok(true));
    let mut index: Value = serde_json::from_str(&whole).unwrap();
    index["files"].as_object_mut().unwrap().remove(WALLET_POLICY).unwrap();
    fs::write(&path, index.to_string()).unwrap();
    assert!(verify(&sealed).unwrap_err().contains("backup-index.json does not name it"));
    assert_eq!(lost(true), Ok(true));
    fs::remove_file(sealed.join(WALLET_POLICY)).unwrap();
    fs::write(&path, whole).unwrap();
    let mut index: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    index["files"].as_object_mut().unwrap().remove(WALLET_POLICY).unwrap();
    fs::write(&path, index.to_string()).unwrap();
    assert!(says("wallet policy file: none"));
    fs::write(sealed.join(WALLET_POLICY), text).unwrap();
    assert!(!says("\"wallet-policy.json\": it is not a file of the sealed set. Fix: "));
}

/// The constants are what `deriveaddresses` of an offline Bitcoin Core 31.1 and 32.1 gives for the
/// published descriptor on each network.
#[test]
fn the_deposit_address_is_that_of_bitcoin_core_on_each_network() {
    let root = Ceremony::new();
    let out = root.assemble(include_str!("data/ceremony.json"), "published").unwrap();
    let text = fs::read_to_string(out.join("manifest.json")).unwrap();
    let mut manifest: Manifest = serde_json::from_str(&text).unwrap();
    for (network, address) in [
        ("bitcoin", "bc1qujq39csslm86lpccvkgt42h5lesrnexhqxy47d92zwmwwa4ayj5skwchyc"),
        ("signet", "tb1qujq39csslm86lpccvkgt42h5lesrnexhqxy47d92zwmwwa4ayj5spxwc7h"),
        ("regtest", "bcrt1qujq39csslm86lpccvkgt42h5lesrnexhqxy47d92zwmwwa4ayj5svly7td"),
    ] {
        manifest.network = network.into();
        assert_eq!(deposit_address(&manifest).unwrap(), address);
    }
    manifest.network = "testnet4".into();
    deposit_address(&manifest).unwrap_err();
}

/// The descriptor with the same extended keys in mainnet's spelling.
fn on_mainnet(descriptor: &str) -> String {
    let mut parts = descriptor.split("tpub");
    let head = parts.next().unwrap().to_owned();
    parts.fold(head, |text, part| {
        let (key, rest) = part.split_once('/').unwrap();
        let mut bytes = base58check_decode(&format!("tpub{key}")).unwrap();
        bytes[..4].copy_from_slice(&[4, 136, 178, 30]);
        format!("{text}{}/{rest}", base58check_encode(&bytes))
    })
}

#[test]
fn receive_and_balance_take_only_a_live_vault() {
    // A mainnet set, because the older commands refuse one.
    let ceremony = Ceremony::new().mainnet();
    let sealed = ceremony.sealed("vault");
    let folder = sealed.to_str().unwrap();
    // Nothing listens at the backend's address, and there is no cookie file.
    let backend = ["--core", "127.0.0.1:1", "--core-auth", "/nonexistent/cookie"];
    let run = |command: &str, args: &[&str]| {
        let mut run = Command::new(env!("CARGO_BIN_EXE_btc-policy-operator-rs"));
        run.arg(command).args(args);
        if command == "balance" {
            run.args(backend);
        }
        let output = run.output().unwrap();
        let text = |bytes| String::from_utf8(bytes).unwrap();
        (output.status.code().unwrap(), text(output.stdout), text(output.stderr))
    };
    // A file that names a secret is not looked at (`OPR-10`).
    fs::write(sealed.join("coordinator-auth.secret"), "decoy").unwrap();
    let (status, address, note) = run("receive", &["--sealed", folder]);
    assert_eq!(status, 0, "{note}");
    assert!(address.starts_with("bc1q") && address.len() == 63 && address.ends_with('\n'));
    assert!(note.contains("on bitcoin. Every deposit reuses it"), "{note}");
    assert!(run("balance", &["--sealed", folder]).2.contains("connect 127.0.0.1:1"));
    // The test signer says so before it looks at a file or at the key (`OPR-30`).
    let sign = ["--sealed", folder, "--key", "/nonexistent/key", "--psbt", "/nonexistent/psbt"];
    let (status, out, note) = run("test-sign", &sign);
    assert!(status == 1 && out.is_empty() && note.contains("the vault is on mainnet"), "{note}");
    // A command line that names no command is a usage error (`OPR-4`).
    for wrong in ["", "spent"] {
        let (status, out, note) = run(wrong, &[]);
        assert!(status == 2 && out.is_empty() && note.contains("Usage: "), "{note}");
    }
    // What standard output did not take is no success (`OPR-4`).
    let key = ceremony.root.join("lost-key");
    for command in [["receive", "--sealed", folder].to_vec(), vec!["key", "new", "--out", key.to_str().unwrap()]] {
        let lost = Command::new(env!("CARGO_BIN_EXE_btc-policy-operator-rs"))
            .args(&command)
            .stdout(fs::File::open("/dev/null").unwrap())
            .output()
            .unwrap();
        assert_eq!(lost.status.code(), Some(1), "{command:?}");
        assert!(String::from_utf8(lost.stderr).unwrap().contains("the output cannot be written"));
    }

    let manifest = |change: &dyn Fn(&mut Value)| {
        let text = fs::read_to_string(sealed.join("manifest.json")).unwrap();
        let mut manifest: Value = serde_json::from_str(&text).unwrap();
        change(&mut manifest);
        manifest.to_string()
    };
    let other = json!(ceremony.spec["user_pubkey"]);
    for (name, text, reason) in [
        ("wallet-id.txt", "00".repeat(32), "wallet-id.txt does not match the sealed manifest"),
        ("descriptor.txt", "wsh()".into(), "descriptor.txt does not match the sealed manifest"),
        ("manifest.json", manifest(&|set| set["network"] = json!("signet")), "manifest hash mismatch"),
        (
            "manifest.json",
            manifest(&|set| set["nodes"][0]["channel_endorsement"] = set["nodes"][1]["channel_endorsement"].clone()),
            "invalid channel endorsement",
        ),
        // The revision is judged before the fields, which another revision may name otherwise.
        ("manifest.json", json!({"protocol_version": 4, "user": other}).to_string(), "of revision 4"),
        ("manifest.json", r#"{"share": [1e400], "protocol_version": 6}"#.into(), "of revision 6"),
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
    for args in [&[][..], &["--sealed", folder, "--index", "0"], &["--sealed", folder, "--sealed", folder]] {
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
    assert!(check_backup(&sealed, None).err().unwrap().contains("not a file of the sealed set"));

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
            "duress_delay_secs must be",
        ),
        (
            set(&[("duress_delay_secs", 1)]),
            set(&[("duress_delay_secs", 0)]),
            "duress_delay_secs must be",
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
    let mainnet = Ceremony::new().mainnet();
    mainnet.refuses_change(operator(179), "test networks only");
    ceremony.refuses_change(
        |spec| spec["pin_attempt_budget"] = json!({"max_attempts": 1025}),
        "pin_attempt_budget",
    );
}

/// `MAN-27`: each of the two waits is six hours where the input leaves it out, whatever the other one says, and
/// every template states both, sealed or not. A guardian takes none without them (`CNF-171`).
#[test]
fn a_wait_that_the_input_leaves_out_is_six_hours() {
    let mut ceremony = Ceremony::new();
    ceremony.spec["policy"]["hot_window_secs"] = json!(172_800);
    let waits = |hold: Option<u64>, delay: Option<u64>, age: u64| {
        move |spec: &mut Value| {
            let policy = spec["policy"].as_object_mut().unwrap();
            for (name, value) in [("hold_secs", hold), ("duress_delay_secs", delay)] {
                policy.remove(name);
                policy.extend(value.map(|value| (name.to_string(), json!(value))));
            }
            policy.insert("max_commitment_age_secs".into(), json!(age));
        }
    };
    for (index, (hold, delay)) in [(None, None), (None, Some(3_600)), (Some(86_400), None)]
        .into_iter()
        .enumerate()
    {
        let (held, kept) = (hold.unwrap_or(21_600), delay.unwrap_or(21_600));
        let mut spec = ceremony.spec.clone();
        waits(hold, delay, held + 180)(&mut spec);
        let out = ceremony.assemble(&spec.to_string(), &format!("waits-{index}")).unwrap();
        ceremony.endorse(&out);
        seal(&out, false).unwrap();
        for node in 0..3 {
            for name in [format!("node-{node}.unsigned.toml"), format!("sealed/node-{node}.toml")] {
                let text = fs::read_to_string(out.join(name)).unwrap();
                GuardianConfig::parse(&text).unwrap();
                for line in [format!("\nhold_secs = {held}\n"), format!("\nduress_delay_secs = {kept}\n")] {
                    assert!(text.contains(&line), "{line}: {text}");
                    let refused = GuardianConfig::parse(&text.replace(&line, "\n")).err().unwrap();
                    assert!(refused.contains("invalid guardian TOML"), "{line}: {refused}");
                }
            }
        }
    }
    ceremony.refuses_change(waits(None, None, 21_779), "hold_secs");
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
    seal(&assembled, false).unwrap();
    let manifest = fs::read_to_string(assembled.join("sealed/manifest.json")).unwrap();
    assert!(manifest.contains("\"max_derivation_index\": 0"));
    ceremony.refuses_change(|spec| spec["policy"]["note"] = json!(1), "expected one of");
    let input = ceremony.root.join("bytes.json");
    fs::write(&input, [b"{\"network\":\"", &[0xff][..], b"\"}"].concat()).unwrap();
    let refused = assemble(&input, &ceremony.root.join("bytes"), false, |_| Ok(())).unwrap_err();
    assert_eq!(refused, "artifact is not UTF-8");
    // The flag is for a filesystem without modes. A folder that others can write to stays refused.
    fs::write(&input, &spec).unwrap();
    let shared = ceremony.root.join("shared");
    fs::create_dir(&shared).unwrap();
    for (mode, status) in [(0o770, 1), (0o700, 0)] {
        fs::set_permissions(&shared, fs::Permissions::from_mode(mode)).unwrap();
        let out = shared.join("out");
        let (code, report, _) = ceremony.run_assemble("077", &["--allow-shared-parent"], "yes\n", &out);
        assert_eq!((code, out.exists()), (Some(status), status == 0));
        assert!(!report.contains("override"));
    }
    // Nor does it admit a folder of another user, whose owner can change its mode: `/` is root's.
    for refused in [
        assemble(&input, Path::new("/btc-policy-ceremony"), true, |_| Ok(())),
        seal(Path::new("/"), true),
    ] {
        assert!(refused.unwrap_err().contains("belongs to another user"));
    }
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
        let refused = check_backup(&sealed, None).err().unwrap();
        assert!(refused.starts_with(&format!("{name}: artifact exceeds its size limit of {limit} bytes")), "{refused}");
        fs::write(&path, text).unwrap();
    }
    check_backup(&sealed, None).unwrap();
    // A sibling and the index each pass with whitespace up to the limit.
    let id = fs::read_to_string(sealed.join("wallet-id.txt")).unwrap();
    replace(&sealed, "wallet-id.txt", &format!("{id:<256}"));
    check_backup(&sealed, None).unwrap();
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
    check_backup(&sealed, None).unwrap();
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
        let refused = check_backup(&sealed, None).err().unwrap_or_default();
        assert!(
            refused.starts_with("node-1.toml: ") && refused.contains(reason) && refused.contains("Fix: "),
            "{refused}: {reason}"
        );
    }
    // Another vault's backup is named before any fault of its own (`OPR-92`).
    let generation = read_ceremony(&sealed).unwrap().manifest_hash;
    let refused = check_backup(&sealed, Some(&"00".repeat(32))).err().unwrap();
    assert!(refused.starts_with(&format!("manifest.json: this is the backup of generation {generation}")), "{refused}");
    replace(&sealed, name, &text);
    check_backup(&sealed, Some(&generation)).unwrap();
}

#[test]
fn the_backup_index_is_closed() {
    let ceremony = Ceremony::new();
    let sealed = ceremony.sealed("assembly");
    let path = sealed.join("backup-index.json");
    let original = fs::read_to_string(&path).unwrap();
    let refused = |text: &str| {
        fs::write(&path, text).unwrap();
        check_backup(&sealed, None).err().unwrap_or_default()
    };
    let changed = |change: &dyn Fn(&mut Value)| {
        let mut index: Value = serde_json::from_str(&original).unwrap();
        change(&mut index);
        refused(&index.to_string())
    };
    assert!(changed(&|index| index["note"] = json!(1)).contains("unknown field"));
    assert!(changed(&|index| index["generation"] = json!("00".repeat(32))).contains("its generation is not the hash"));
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
    let found = check_backup(&sealed, None).err().unwrap();
    assert!(found.contains("descriptor-backup.json: duplicate name"));
}

/// `OPR-78` and `OPR-79`: the lock is shown in its three forms and confirmed before anything is written.
/// On mainnet a lock below the default takes its own value, and the folder keeps the record.
#[test]
fn the_operator_confirms_the_recovery_timelock() {
    let (mut long, mut short) = (Ceremony::new().mainnet(), Ceremony::new().mainnet());
    long.spec["recovery_timelock"] = json!(4_224_679);
    short.spec["recovery_timelock"] = json!(0x0040_0000 | 15_188);
    let record = "timelock-confirmation.txt";
    for (ceremony, lock, answer) in [
        (&Ceremony::new(), "0.02 days (2048 s, 4 units of 512 seconds, raw value 4194308)", "yes"),
        (&long, "180.00 days (15552000 s, 30375 units of 512 seconds, raw value 4224679)", "yes"),
        (&short, "90.00 days (7776256 s, 15188 units of 512 seconds, raw value 4209492)", "90.00 days"),
    ] {
        let out = ceremony.root.join("out");
        for wrong in ["", answer, "y\n", if answer == "yes" { "90.00 days\n" } else { "yes\n" }] {
            let (code, report, asked) = ceremony.run_assemble("077", &[], wrong, &out);
            assert_eq!((code, report.as_str(), out.exists()), (Some(1), "", false), "{wrong:?}");
            assert!(asked.contains(lock) && asked.contains("earliest maturity for coins confirmed now: 2"));
            assert_eq!(asked.contains("below the default"), !lock.starts_with("180"));
        }
        let (code, report, _) = ceremony.run_assemble("077", &[], &format!("{answer}\n"), &out);
        assert_eq!(code, Some(0));
        for part in [lock, "turns duress into theft", "a relative lock of at least 2016 blocks", "hold_secs 15 (0 h 00 min)", "learn of coins that arrive there. No sweep is sent before the quiet time is over, and nobody is told when the Duress PIN is used. So help comes only after that, and only if the sweep goes through.", "duress_delay_secs 1 is a ceiling", "earlier than 0 s after"] {
            assert!(report.contains(part), "{part}: {report}");
        }
        assert_eq!(out.join(record).exists(), answer != "yes");
    }
    let kept = fs::read_to_string(short.root.join("out").join(record)).unwrap();
    assert!(kept.contains("typed: 90.00 days\n") && kept.contains("raw value 4209492"), "{kept}");
}

#[test]
fn ceremony_output_is_owner_only_under_any_umask() {
    let ceremony = Ceremony::new();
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
        assert_eq!(ceremony.run_assemble(umask, &[], "yes\n", &assembly).0, Some(0), "{umask}");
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
        check_backup(&sealed, None).unwrap();
    }
}
