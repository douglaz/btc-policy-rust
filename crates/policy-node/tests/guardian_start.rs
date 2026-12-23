//! What a revision-five guardian refuses in its start configuration, on real processes.

use policy_crypto::rev5::{random, Key};
use policy_operator::rev5::{assemble, seal};
use serde_json::{json, Value};
use std::fs::{self, Permissions};
use std::io::Write;
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_btc-policy-node-rs");
const EXACT: u64 = 9_007_199_254_740_991;

struct Guardian {
    folder: PathBuf,
    process: Child,
    bundle: Value,
}

struct Root(PathBuf);

impl Drop for Root {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

impl Drop for Guardian {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

impl Guardian {
    fn enroll(folder: PathBuf) -> Self {
        fs::create_dir(&folder).unwrap();
        fs::set_permissions(&folder, Permissions::from_mode(0o700)).unwrap();
        let mut process = Command::new(BIN)
            .args(["--v2", "--enroll"])
            .arg(&folder)
            .args(["--allow-weak-kdf", "--allow-durable-config"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut input = process.stdin.take().unwrap();
        input.write_all(b"1111\n2222\n").unwrap();
        let mut guardian = Self {
            folder,
            process,
            bundle: Value::Null,
        };
        let until = Instant::now() + Duration::from_secs(30);
        while guardian.bundle.is_null() {
            assert!(Instant::now() < until, "the guardian wrote no bundle");
            sleep(Duration::from_millis(20));
            let text = fs::read_to_string(guardian.folder.join("bundle.json")).unwrap_or_default();
            guardian.bundle = serde_json::from_str(&text).unwrap_or_default();
        }
        guardian
    }

    /// The exit code of one ceremony request, and what it printed.
    fn ask(&self, mode: &str, file: &Path) -> (i32, String) {
        let output = Command::new(BIN)
            .args(["--v2", mode])
            .arg(&self.folder)
            .arg(file)
            .output()
            .unwrap();
        let text = [output.stdout, output.stderr].concat();
        (
            output.status.code().unwrap(),
            String::from_utf8(text).unwrap().trim().to_owned(),
        )
    }

    fn start(&self, text: impl AsRef<[u8]>) -> (i32, String) {
        let path = self
            .folder
            .join(format!("{}.toml", hex::encode(random::<8>().unwrap())));
        fs::write(&path, text).unwrap();
        fs::set_permissions(&path, Permissions::from_mode(0o600)).unwrap();
        self.ask("--start", &path)
    }
}

#[test]
fn a_guardian_refuses_a_noncanonical_start_configuration() {
    let folder = format!("guardian-start-{}", hex::encode(random::<8>().unwrap()));
    let root = Root(std::env::temp_dir().join(folder));
    fs::create_dir(&root.0).unwrap();
    fs::set_permissions(&root.0, Permissions::from_mode(0o700)).unwrap();
    let mut guardians: Vec<_> = (0..3)
        .map(|index| Guardian::enroll(root.0.join(format!("guardian-{index}"))))
        .collect();
    guardians.sort_by_key(|guardian| guardian.bundle["signing_pubkey"].to_string());

    // Distinct free ports. Nothing answers at any of them.
    let held: Vec<_> = (0..4)
        .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
        .collect();
    let ports: Vec<_> = held
        .iter()
        .map(|socket| socket.local_addr().unwrap().port())
        .collect();
    drop(held);
    let backend = format!("127.0.0.1:{}", ports[3]);
    let key = || hex::encode(Key::generate().unwrap().public_key());
    let members: Vec<_> = guardians
        .iter()
        .zip(&ports)
        .map(|(guardian, port)| {
            json!({
                "signing_pubkey": guardian.bundle["signing_pubkey"],
                "channel_pubkey": guardian.bundle["channel_pubkey"],
                "endpoints": [format!("127.0.0.1:{port}")],
                "chain_backend": backend,
            })
        })
        .collect();
    let mut spec: Value = serde_json::from_str(include_str!(
        "../../policy-operator/tests/data/ceremony.json"
    ))
    .unwrap();
    spec["guardians"] = json!(members);
    spec["network"] = json!("regtest");
    spec["user_pubkey"] = json!(key());
    spec["recovery_pubkeys"] = json!([key(), key(), key()]);
    spec["coordinator_auth_pubkey"] = json!(key());
    spec["policy"]["hot_max_per_window"] = json!(EXACT);
    // Each start derives every key of the range. A short one keeps this test quick.
    spec["policy"]["max_derivation_index"] = json!(2);
    spec["read_auth"] = json!(false);
    spec["escape_operator"] = json!({"recipient": 1, "endpoint": "127.0.0.1:7000"});
    let (input, assembly) = (root.0.join("ceremony.json"), root.0.join("assembly"));
    fs::write(&input, spec.to_string()).unwrap();
    assemble(&input, &assembly).unwrap();

    for (id, guardian) in guardians.iter().enumerate() {
        let (code, signature) = guardian.ask(
            "--endorse",
            &assembly.join(format!("node-{id}.unsigned.toml")),
        );
        assert_eq!(code, 0, "{signature}");
        fs::write(assembly.join(format!("endorsement-{id}.txt")), signature).unwrap();
    }
    seal(&assembly).unwrap();

    let guardian = &guardians[0];
    let template = fs::read_to_string(assembly.join("sealed/node-0.toml")).unwrap();
    let filled = template
        .replace(
            "REPLACE-ON-THE-GUARDIAN:base64-of-rpcuser:rpcpassword",
            "dXNlcjpwYXNz",
        )
        .replace(
            "REPLACE-ON-THE-GUARDIAN:64-hex-shared-with-the-escape-wallet",
            &"5a".repeat(32),
        );
    let edit = |from: &str, to: &str| {
        assert!(filled.contains(from), "{from}");
        filled.replacen(from, to, 1)
    };
    let port = ports[3];
    for bad in [
        format!("localhost:{port}"),
        format!("127.0.0.1:0{port}"),
        format!("127.1:{port}"),
        format!("[0:0:0:0:0:0:0:1]:{port}"),
        format!("[::1%1]:{port}"),
        "127.0.0.1:0".into(),
        "127.0.0.1".into(),
    ] {
        let (code, message) = guardian.start(&edit(&backend, &bad));
        assert_eq!(code, 64, "{bad}: {message}");
        assert!(message.contains("canonical IP literal"), "{bad}: {message}");
    }
    let (code, message) = guardian.start(&edit(&backend, "192.0.2.1:8332"));
    assert_eq!(
        (code, message.contains("loopback")),
        (64, true),
        "{message}"
    );

    let endpoint = "endpoint = \"127.0.0.1:7000\"\n";
    let pinned = format!("{endpoint}tls_pubkey_hex = \"{}\"\n", "ab".repeat(32));
    let (code, message) = guardian.start(&edit(endpoint, &pinned));
    assert_eq!(code, 64, "{message}");
    assert!(message.contains("tls_pubkey_hex"), "{message}");

    let (code, message) = guardian.start(&edit(&EXACT.to_string(), &(EXACT + 1).to_string()));
    assert_eq!(code, 64, "{message}");
    assert!(message.contains("2^53 - 1"), "{message}");

    let padded = |size: usize| format!("{filled}{}", "\n".repeat(size - filled.len()));
    let (code, message) = guardian.start(&padded(262_145));
    assert_eq!(code, 101, "{message}");
    assert!(message.contains("size limit"), "{message}");
    let (code, message) = guardian.start(vec![0xff; 262_145]);
    assert_eq!(code, 101, "{message}");
    assert!(message.contains("size limit"), "{message}");

    // The same guardian is still held. The canonical text at the limit passes every one of those
    // checks, and stops only at the backend that is not there.
    for text in [filled.clone(), padded(262_144)] {
        assert_eq!(guardian.start(&text), (120, "backend check failed".into()));
    }
}
