//! What a revision-five guardian refuses in its start configuration, on real processes.

mod free_ports;

use free_ports::free_ports;
use policy_btc::PUBLIC_SIGNET_CHALLENGE;
use policy_crypto::rev5::{public_child, random, Key, GUARDIAN_CHAIN_CODE};
use policy_operator::rev5::{assemble, seal};
use rustix::process::{getrlimit, prlimit, Pid, Resource, Rlimit};
use serde_json::{json, Value};
use std::fs::{self, File, Permissions};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread::{self, sleep};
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
        let (reader, mut input) = std::io::pipe().unwrap();
        input.write_all(b"1111\n2222\n").unwrap();
        Self::enroll_with(folder, reader.into())
    }

    fn enroll_with(folder: PathBuf, input: Stdio) -> Self {
        Self::enroll_as(folder, input, &["--allow-weak-kdf", "--allow-durable-config"])
    }

    fn enroll_as(folder: PathBuf, input: Stdio, flags: &[&str]) -> Self {
        let socket = folder.join("ceremony.sock");
        assert!(
            socket.as_os_str().len() < 108,
            "a Unix socket path must be under 108 bytes, so TMPDIR must be shorter: {}",
            socket.display()
        );
        fs::create_dir(&folder).unwrap();
        fs::set_permissions(&folder, Permissions::from_mode(0o700)).unwrap();
        let process = Command::new(BIN)
            .args(["--v2", "--ceremony"])
            .arg(&folder)
            .args(flags)
            .stdin(input)
            .stdout(Stdio::null())
            .stderr(File::create(folder.join("stderr")).unwrap())
            .spawn()
            .unwrap();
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
        self.ask_with(mode, file, &[])
    }

    fn ask_with(&self, mode: &str, file: &Path, flags: &[&str]) -> (i32, String) {
        let output = Command::new(BIN)
            .args(["--v2", mode])
            .arg(&self.folder)
            .arg(file)
            .args(flags)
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

/// A backend without wallet support, whose every other reply is `info`.
fn backend_at(port: u16, info: Arc<Mutex<Value>>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).unwrap();
    thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let (mut line, mut length) = (String::new(), 0);
            while reader.read_line(&mut line).unwrap_or(0) > 2 {
                if let Some(size) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    length = size.trim().parse().unwrap();
                }
                line.clear();
            }
            let mut ask = vec![0; length];
            let _ = reader.read_exact(&mut ask);
            let body = if String::from_utf8_lossy(&ask).contains("wallet") {
                json!({"result": null, "error": {"code": -32601, "message": "Method not found"}})
            } else {
                json!({"result": *info.lock().unwrap(), "error": null})
            }
            .to_string();
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
        }
    });
}

#[test]
fn a_new_guardian_takes_the_folder_of_one_that_ended() {
    let folder = format!("guardian-again-{}", hex::encode(random::<8>().unwrap()));
    let root = Root(std::env::temp_dir().join(folder));
    let first = Guardian::enroll(root.0.clone());
    let ended = first.bundle.clone();
    fs::remove_file(root.0.join("ceremony.sock")).unwrap();
    // `MAN-43`: while the first one lives, no other takes its folder, without its socket too.
    let early = Command::new(BIN)
        .args(["--v2", "--enroll"])
        .arg(&root.0)
        .args(["--allow-weak-kdf", "--allow-durable-config"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(early.status.code(), Some(140), "{early:?}");
    drop(first);
    let mut second = Command::new(BIN)
        .args(["--v2", "--enroll"])
        .arg(&root.0)
        .args(["--allow-weak-kdf", "--allow-durable-config"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        // Its warnings have nowhere to go, which must not end it.
        .stderr(File::options().write(true).open("/dev/full").unwrap())
        .spawn()
        .unwrap();
    let mut input = second.stdin.take().unwrap();
    input.write_all(b"1111\n2222\n").unwrap();
    let printed: Vec<_> = BufReader::new(second.stdout.take().unwrap())
        .lines()
        .take(5)
        .map(Result::unwrap)
        .collect();
    second.kill().unwrap();
    second.wait().unwrap();
    let printed: Value = serde_json::from_str(&printed.concat()).unwrap();
    let written = fs::read_to_string(root.0.join("bundle.json")).unwrap();
    assert_eq!(serde_json::from_str::<Value>(&written).unwrap(), printed);
    assert_ne!(printed, ended);
    // `WIR-13`: exactly these three, and the signing key is the published parent's `/0/0` child.
    assert_eq!(printed.as_object().unwrap().len(), 3);
    let point = |name: &str| hex::decode(printed[name].as_str().unwrap()).unwrap();
    let parent = point("parent_pubkey").try_into().unwrap();
    let (middle, chain) = public_child(&parent, &GUARDIAN_CHAIN_CODE, 0).unwrap();
    let signing = public_child(&middle, &chain, 0).unwrap().0;
    assert_eq!(signing.to_vec(), point("signing_pubkey"));
    assert_eq!(point("channel_pubkey").len(), 33);
}

#[test]
fn a_guardian_refuses_a_noncanonical_start_and_outlives_a_shortage() {
    let folder = format!("guardian-start-{}", hex::encode(random::<8>().unwrap()));
    let root = Root(std::env::temp_dir().join(folder));
    fs::create_dir(&root.0).unwrap();
    fs::set_permissions(&root.0, Permissions::from_mode(0o700)).unwrap();
    let mut guardians: Vec<_> = (0..3)
        .map(|index| Guardian::enroll(root.0.join(format!("guardian-{index}"))))
        .collect();
    guardians.sort_by_key(|guardian| guardian.bundle["signing_pubkey"].to_string());

    // Nothing answers at any of them.
    let ports = free_ports(4);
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
    assert_eq!(spec["network"], "signet");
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
    assemble(&input, &assembly, false, |_| Ok(())).unwrap();

    for (id, guardian) in guardians.iter().enumerate() {
        let (code, signature) = guardian.ask(
            "--endorse",
            &assembly.join(format!("node-{id}.unsigned.toml")),
        );
        assert_eq!(code, 0, "{signature}");
        fs::write(assembly.join(format!("endorsement-{id}.txt")), signature).unwrap();
    }
    // An endorsement is worth its text only, so one that cannot be printed has failed.
    let unprinted = Command::new(BIN)
        .args(["--v2", "--endorse"])
        .args([&guardians[0].folder, &assembly.join("node-0.unsigned.toml")])
        .stdout(File::options().write(true).open("/dev/full").unwrap())
        .output()
        .unwrap();
    assert_eq!(unprinted.status.code(), Some(128));
    seal(&assembly, false).unwrap();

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

    // `MAN-9`: the delay has no default, and the start checks it as the ceremony does.
    let delay = filled.lines().find(|line| line.starts_with("duress_delay_secs = ")).unwrap();
    let delay = format!("{delay}\n");
    for (without, reason) in [
        ("duress_delay_secs = 0\n", "duress_delay_secs must be at least 1"),
        ("", "invalid guardian TOML"),
    ] {
        let (code, message) = guardian.start(&edit(&delay, without));
        assert_eq!((code, message.contains(reason)), (64, true), "{message}");
    }

    // `MAN-36`: no signature covers the values outside the manifest hash, so the guardian holds a start
    // to the template it endorsed last.
    let unsigned = fs::read_to_string(assembly.join("node-0.unsigned.toml")).unwrap();
    let said = fs::read_to_string(guardian.folder.join("stderr")).unwrap();
    let shown = "endorsed with hold_secs 86400, max_commitment_age_secs 172800, combine_slack_secs 3600, \
        duress_delay_secs 43200, epsilon_secs 60, delivery_horizon_secs 60, max_attempts 5, \
        window_secs 3600, backoff_schedule [0], lockout_secs 900\n";
    assert!(said.contains(shown), "{said}");
    let asked = root.0.join("asked.toml");
    let endorse = |text: &str| {
        fs::write(&asked, text).unwrap();
        let (code, message) = guardian.ask("--endorse", &asked);
        assert_eq!(code, 0, "{message}");
    };
    // `MAN-38`: this guardian has the test cost of a PIN and durable storage, so it serves no mainnet vault.
    fs::write(&asked, unsigned.replacen("\"signet\"", "\"bitcoin\"", 1)).unwrap();
    for (flags, status) in [(&[][..], 135), (&["--pilot-mainnet"][..], 149)] {
        let (code, message) = guardian.ask_with("--endorse", &asked, flags);
        assert_eq!(code, status, "{message}");
    }
    let mainnet = root.0.join("mainnet.toml");
    fs::write(&mainnet, filled.replacen("\"signet\"", "\"bitcoin\"", 1)).unwrap();
    fs::set_permissions(&mainnet, Permissions::from_mode(0o600)).unwrap();
    let (code, message) = guardian.ask_with("--start", &mainnet, &["--pilot-mainnet"]);
    assert_eq!(code, 149, "{message}");
    // Each override alone is enough. The weak cost alone needs a RAM disk.
    let ram = Root(Path::new("/dev/shm").join(root.0.file_name().unwrap()));
    for (folder, flag) in [
        (root.0.join("durable"), "--allow-durable-config"),
        (ram.0.clone(), "--allow-weak-kdf"),
    ] {
        let (reader, mut input) = std::io::pipe().unwrap();
        input.write_all(b"1111\n2222\n").unwrap();
        let other = Guardian::enroll_as(folder, reader.into(), &[flag]);
        let start = other.folder.join("mainnet.toml");
        fs::copy(&mainnet, &start).unwrap();
        for (mode, file) in [("--endorse", &asked), ("--start", &start)] {
            let (code, message) = other.ask_with(mode, file, &["--pilot-mainnet"]);
            assert_eq!(code, 149, "{flag}: {message}");
        }
    }
    for name in [
        "hold_secs = ",
        "duress_delay_secs = ",
        "max_attempts = ",
        "backoff_schedule = [",
        "rpc_addr = \"127.0.0.1:",
        "endpoint = \"127.0.0.1:",
    ] {
        let changed = |text: &str| {
            let (before, after) = text.split_once(&format!("\n{name}")).expect(name);
            let digits = after.find(|each: char| !each.is_ascii_digit()).unwrap();
            let value = after[..digits].parse::<u64>().unwrap() + 1;
            format!("{before}\n{name}{value}{}", &after[digits..])
        };
        let other = changed(&filled);
        let (code, message) = guardian.start(&other);
        assert_eq!((code, message.contains("endorsed last")), (148, true), "{name}: {message}");
        endorse(&changed(&unsigned));
        assert_eq!(guardian.start(&filled).0, 148, "{name}");
        assert_eq!(guardian.start(&other).0, 120, "{name}");
        endorse(&unsigned);
    }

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

    // It holds its keys in memory only, so a passing lack of descriptors or threads must not end it.
    let starved = |resource: Resource, visit: &dyn Fn()| {
        let pid = Some(Pid::from_child(&guardian.process));
        let full = getrlimit(resource);
        let none = Rlimit {
            current: Some(1),
            maximum: full.maximum,
        };
        prlimit(pid, resource, none).unwrap();
        // The `accept` that already waits still works. The later ones meet the shortage.
        for _ in 0..3 {
            visit();
            sleep(Duration::from_millis(100));
        }
        prlimit(pid, resource, full).unwrap();
    };
    starved(Resource::Nofile, &|| {
        let _ = UnixStream::connect(guardian.folder.join("ceremony.sock"));
    });

    // A signet backend must also name the public challenge, in either case.
    let info = Arc::new(Mutex::new(Value::Null));
    backend_at(port, Arc::clone(&info));
    let public = PUBLIC_SIGNET_CHALLENGE.to_ascii_uppercase();
    let usable = |chain: &str, challenge: Option<&str>| {
        let mut reply = json!({"chain": chain, "blocks": 1, "bestblockhash": "00",
            "initialblockdownload": false, "txindex": {"synced": true},
            "incrementalfee": 0.00001});
        if let Some(challenge) = challenge {
            reply["signet_challenge"] = json!(challenge);
        }
        reply
    };
    let start = |reply: Value| {
        *info.lock().unwrap() = reply;
        guardian.start(&filled)
    };
    for (chain, challenge) in [
        ("signet", None),
        ("signet", Some("51")),
        ("regtest", None),
        ("regtest", Some(public.as_str())),
    ] {
        assert_eq!(
            start(usable(chain, challenge)),
            (120, "backend check failed: wrong network".into()),
            "{chain} {challenge:?}"
        );
    }
    // An unusable backend is refused before the bind. Each fault joins the ones before it and is the
    // one refused.
    let taken = TcpListener::bind(("127.0.0.1", ports[0])).unwrap();
    let mut reply = usable("signet", Some(&public));
    for (member, value, cause) in [
        ("incrementalfee", json!(0.00001001), "fee is 1001 sat/kvB"),
        ("txindex", json!({"synced": false}), "index is not synced"),
        ("txindex", Value::Null, "txindex=1"),
        ("initialblockdownload", json!(true), "initial block"),
        ("chain", json!("main"), "wrong network"),
    ] {
        reply[member] = value;
        let (code, message) = start(reply.clone());
        assert_eq!((code, message.lines().count()), (120, 1), "{message}");
        assert!(message.contains(cause), "{cause}: {message}");
    }
    // The missing wallet support is told once, and before the bind.
    assert_eq!(start(usable("signet", Some(&public))).0, 121);
    drop(taken);
    let until = Instant::now() + Duration::from_secs(5);
    let warnings = || {
        let said = fs::read_to_string(guardian.folder.join("stderr")).unwrap();
        said.matches("cannot be used now").count()
    };
    while warnings() != 1 {
        assert!(Instant::now() < until, "{} wallet warnings", warnings());
        sleep(Duration::from_millis(20));
    }
    // The success text has nowhere to go. The generation is claimed by then, so the start counts.
    let path = guardian.folder.join("node.toml");
    fs::write(&path, &filled).unwrap();
    fs::set_permissions(&path, Permissions::from_mode(0o600)).unwrap();
    let started = Command::new(BIN)
        .args(["--v2", "--start"])
        .args([&guardian.folder, &path])
        .stdout(File::options().write(true).open("/dev/full").unwrap())
        .output()
        .unwrap();
    assert_eq!((started.status.code(), started.stderr), (Some(0), vec![]));
    // Two keys and the PIN slots, each in a locked page of its own.
    assert_eq!(locked_kib(&guardian.process), 3 * 4);

    let health = || {
        let mut stream = TcpStream::connect(("127.0.0.1", ports[0])).ok()?;
        stream
            .set_read_timeout(Some(Duration::from_millis(300)))
            .ok()?;
        stream.write_all(b"GET /healthz HTTP/1.1\r\n\r\n").ok()?;
        let mut reply = String::new();
        stream.read_to_string(&mut reply).ok()?;
        reply.starts_with("HTTP/1.1 200").then_some(())
    };
    for resource in [Resource::Nofile, Resource::Nproc] {
        starved(resource, &|| {
            health();
        });
        let until = Instant::now() + Duration::from_secs(5);
        while health().is_none() {
            assert!(Instant::now() < until, "{resource:?} ended the guardian");
            sleep(Duration::from_millis(50));
        }
    }
}

/// What the kernel holds in memory for this process, whatever swap the host has.
fn locked_kib(process: &Child) -> u64 {
    let status = fs::read_to_string(format!("/proc/{}/status", process.id())).unwrap();
    let (_, size) = status.split_once("VmLck:").unwrap();
    size.split_whitespace().next().unwrap().parse().unwrap()
}

/// `MAN-16`: without locked memory no key is drawn, and nothing is published.
#[test]
fn a_guardian_that_may_lock_no_memory_ends() {
    let name = format!("guardian-lock-{}", hex::encode(random::<8>().unwrap()));
    let root = Root(std::env::temp_dir().join(name));
    fs::create_dir(&root.0).unwrap();
    fs::set_permissions(&root.0, Permissions::from_mode(0o700)).unwrap();
    let mut process = Command::new("sh")
        .args([
            "-c",
            "ulimit -l 0 && exec \"$0\" \"$@\"",
            BIN,
            "--v2",
            "--ceremony",
        ])
        .arg(&root.0)
        .args(["--allow-weak-kdf", "--allow-durable-config"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // The guardian can end before it reads a PIN.
    let _ = process.stdin.take().unwrap().write_all(b"1111\n2222\n");
    let code = loop {
        if let Some(status) = process.try_wait().unwrap() {
            break status.code();
        }
        if root.0.join("bundle.json").exists() {
            process.kill().unwrap();
            process.wait().unwrap();
            panic!("the guardian drew its keys");
        }
        sleep(Duration::from_millis(20));
    };
    let mut said = String::new();
    let mut errors = process.stderr.take().unwrap();
    errors.read_to_string(&mut said).unwrap();
    assert_eq!(code, Some(128), "{said}");
    assert!(said.contains("memory-lock limit"), "{said}");
    assert!(!root.0.join("ceremony.sock").exists());
}

/// `MAN-20`, `STO-11`: a reader that takes more than the two lines keeps the PINs in its buffer.
#[test]
fn a_guardian_reads_its_two_pin_lines_and_no_byte_more() {
    let name = format!("guardian-pins-{}", hex::encode(random::<8>().unwrap()));
    let root = Root(std::env::temp_dir().join(name));
    let (mut rest, mut input) = std::io::pipe().unwrap();
    input.write_all(b"1111\n2222\nrest").unwrap();
    drop(input);
    let _guardian = Guardian::enroll_with(root.0.clone(), rest.try_clone().unwrap().into());
    let mut left = String::new();
    rest.read_to_string(&mut left).unwrap();
    assert_eq!(left, "rest");
}

/// `MAN-43`: the ceremony folder is a real directory with mode 0700 exactly. Another user's folder
/// needs a second user to test.
#[test]
fn a_folder_that_is_not_this_users_alone_starts_nothing() {
    let name = format!("guardian-folder-{}", hex::encode(random::<8>().unwrap()));
    let root = Root(std::env::temp_dir().join(name));
    fs::create_dir(&root.0).unwrap();
    let (real, link) = (root.0.join("real"), root.0.join("link"));
    fs::create_dir(&real).unwrap();
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let ceremony = |folder: &Path, input: Stdio| {
        Command::new(BIN)
            .args(["--v2", "--ceremony"])
            .arg(folder)
            .args(["--allow-weak-kdf", "--allow-durable-config"])
            .stdin(input)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap()
    };
    for (folder, mode) in [
        (&link, 0o700),
        (&link.join(""), 0o700),
        (&link.join("."), 0o700),
        (&real, 0o750),
        (&real, 0o500),
        (&real, 0o1700),
    ] {
        fs::set_permissions(&real, Permissions::from_mode(mode)).unwrap();
        let status = ceremony(folder, Stdio::null()).wait().unwrap();
        assert_eq!(status.code(), Some(139), "{folder:?} {mode:o}");
    }
    fs::set_permissions(&real, Permissions::from_mode(0o700)).unwrap();

    // The folder that was checked is the one that is used, whatever stands at its path later.
    let waits = |file: PathBuf| {
        let until = Instant::now() + Duration::from_secs(30);
        while !file.exists() {
            assert!(Instant::now() < until, "no {}", file.display());
            sleep(Duration::from_millis(20));
        }
    };
    let mut guardian = Guardian {
        process: ceremony(&real.join(""), Stdio::piped()),
        folder: root.0.join("moved"),
        bundle: Value::Null,
    };
    waits(real.join("ceremony.sock"));
    fs::rename(&real, &guardian.folder).unwrap();
    fs::create_dir(&real).unwrap();
    let mut input = guardian.process.stdin.take().unwrap();
    input.write_all(b"1111\n2222\n").unwrap();
    waits(guardian.folder.join("bundle.json"));
    assert_eq!(fs::read_dir(&real).unwrap().count(), 0);
}

/// Only `--v2` starts a guardian. Anything else starts nothing and names it.
#[test]
fn without_v2_nothing_starts() {
    for args in [
        &[][..],
        &["--enroll"],
        &["--config", "none.toml"],
        &["--insecure-demo", "--enroll"],
        &["--ceremony", "--v2"],
    ] {
        let output = Command::new(BIN).args(args).output().unwrap();
        let error = String::from_utf8(output.stderr).unwrap();
        assert_eq!(
            (output.status.code(), output.stdout),
            (Some(1), vec![]),
            "{args:?}"
        );
        assert!(
            error.lines().count() == 1 && error.contains("--v2"),
            "{args:?}: {error}"
        );
    }
}
