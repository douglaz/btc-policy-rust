//! The setup protocol on a real guardian process, with a scripted local Bitcoin Core.

#[path = "../../policy-operator/tests/support/mod.rs"]
mod fixture;
mod free_ports;

use free_ports::free_ports;
use policy_btc::{ended_reply, PUBLIC_SIGNET_CHALLENGE};
use policy_crypto::rev5::{public_child, Key, GUARDIAN_CHAIN_CODE};
use policy_fed::rev5::{
    setup::{self, Bundle, Pairing},
    tls, GuardianConfig, Health, Manifest, REVISION,
};
use rustix::process::{prlimit, Pid, Resource, Rlimit};
use rustls::{ClientConfig, ClientConnection, StreamOwned};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};
use std::thread;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

const BIN: &str = env!("CARGO_BIN_EXE_btc-policy-node-rs");
const WAIT: Duration = Duration::from_secs(10);

struct Backend {
    addr: SocketAddr,
    info: Arc<Mutex<Value>>,
    stop: Arc<AtomicBool>,
    pause: Arc<AtomicBool>,
    waiting: Arc<AtomicBool>,
    worker: Option<thread::JoinHandle<()>>,
}

impl Backend {
    fn new() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let info = Arc::new(Mutex::new(json!({
            "chain": "regtest", "initialblockdownload": false, "blocks": 0,
            "bestblockhash": "00".repeat(32),
        })));
        let stop = Arc::new(AtomicBool::new(false));
        let pause = Arc::new(AtomicBool::new(false));
        let waiting = Arc::new(AtomicBool::new(false));
        let (wanted, done) = (Arc::clone(&info), Arc::clone(&stop));
        let (paused, called) = (Arc::clone(&pause), Arc::clone(&waiting));
        let worker = thread::spawn(move || {
            while !done.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        while paused.load(Ordering::Acquire) && !done.load(Ordering::Acquire) {
                            called.store(true, Ordering::Release);
                            thread::sleep(Duration::from_millis(2));
                        }
                        let info = wanted.lock().unwrap().clone();
                        let _ = backend_reply(&mut stream, &info);
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2));
                    }
                    Err(error) => panic!("{error}"),
                }
            }
        });
        Self {
            addr,
            info,
            stop,
            pause,
            waiting,
            worker: Some(worker),
        }
    }
}

impl Drop for Backend {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        self.worker.take().unwrap().join().unwrap();
    }
}

fn backend_reply(mut stream: &mut TcpStream, info: &Value) -> Option<()> {
    stream.set_read_timeout(Some(WAIT)).ok()?;
    let mut reader = BufReader::new(&mut stream);
    let mut line = String::new();
    let mut length = 0;
    while reader.read_line(&mut line).ok()? > 2 {
        if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
            length = value.trim().parse::<usize>().ok()?;
        }
        line.clear();
    }
    let mut body = vec![0; length];
    reader.read_exact(&mut body).ok()?;
    let ask: Value = serde_json::from_slice(&body).ok()?;
    let result = match ask["method"].as_str()? {
        "getblockchaininfo" => info.clone(),
        "getindexinfo" => json!({"txindex": {"synced": true}}),
        "getnetworkinfo" => json!({"incrementalfee": 0.00001}),
        "getmempoolinfo" => json!({"incrementalrelayfee": 0.00001}),
        "getbestblockhash" => info["bestblockhash"].clone(),
        "getblockcount" => info["blocks"].clone(),
        _ => Value::Null,
    };
    let error = result
        .is_null()
        .then(|| json!({"code": -32601, "message": "unavailable in fixture"}));
    let reply = json!({"result": result, "error": error, "id": ask["id"]}).to_string();
    write!(
        stream,
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
        reply.len()
    )
    .ok()
}

struct Guardian {
    process: Child,
    code: Pairing,
    screen: Arc<Mutex<Vec<String>>>,
}

impl Drop for Guardian {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

fn guardian_command(endpoint: &str, backend: SocketAddr, flags: &[&str]) -> Command {
    let mut command = Command::new(BIN);
    command
        .args([
            "--v2",
            "--endpoint",
            endpoint,
            "--chain-backend",
            &backend.to_string(),
        ])
        .args(flags)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

fn process(endpoint: &str, backend: SocketAddr, flags: &[&str]) -> Child {
    guardian_command(endpoint, backend, flags).spawn().unwrap()
}

impl Guardian {
    fn new(endpoint: &str, backend: SocketAddr, flags: &[&str]) -> Self {
        let mut process = process(endpoint, backend, flags);
        let mut input = process.stdin.take().unwrap();
        input.write_all(b"user:pass\n").unwrap();
        if flags.contains(&"--escape-credential") {
            writeln!(input, "{}", "a5".repeat(32)).unwrap();
        }
        drop(input);
        let mut stdout = BufReader::new(process.stdout.take().unwrap());
        let mut line = Zeroizing::new(String::new());
        stdout.read_line(&mut line).unwrap();
        let code = match Pairing::read(&line) {
            Ok(code) => code,
            Err(reason) => {
                let _ = process.kill();
                let output = process.wait_with_output().unwrap();
                panic!(
                    "guardian pairing code: {reason}; {}",
                    String::from_utf8_lossy(&output.stderr)
                );
            }
        };
        let stderr = BufReader::new(process.stderr.take().unwrap());
        let screen = Arc::new(Mutex::new(Vec::new()));
        let saved = Arc::clone(&screen);
        thread::spawn(move || {
            // Keep stdout open while the process serves.
            let _stdout = stdout;
            for line in stderr.lines().map_while(Result::ok) {
                saved.lock().unwrap().push(line);
            }
        });
        Self {
            process,
            code,
            screen,
        }
    }

    fn dial(&self, key: &Key) -> Arc<ClientConfig> {
        tls::setup_coordinator(&[17; 32], key, self.code.tls_key).unwrap()
    }

    fn connect(&self, dial: Arc<ClientConfig>) -> StreamOwned<ClientConnection, TcpStream> {
        let address: SocketAddr = self.code.endpoints[0].parse().unwrap();
        let mut socket = TcpStream::connect(address).unwrap();
        socket.set_read_timeout(Some(WAIT)).unwrap();
        socket.set_write_timeout(Some(WAIT)).unwrap();
        let mut session = ClientConnection::new(dial, address.ip().into()).unwrap();
        session.complete_io(&mut socket).unwrap();
        StreamOwned::new(session, socket)
    }

    fn ask(&self, dial: &Arc<ClientConfig>, path: &str, body: &Value) -> (Option<u16>, Value) {
        let body = Zeroizing::new(body.to_string());
        let mut link = self.connect(Arc::clone(dial));
        write!(link, "POST {path} HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}", body.len(), body.as_str()).unwrap();
        read_reply(&mut link)
    }

    fn pair(&self, key: &Key, version: u32, own: bool) -> (Option<u16>, Value) {
        let secret = if own {
            hex::encode(&self.code.secret[..])
        } else {
            "fe".repeat(16)
        };
        self.ask(&self.dial(key), setup::PAIR_PATH, &json!({
            "protocol_version": version, "secret": secret, "coordinator_auth_pubkey": hex::encode(key.public_key()),
        }))
    }

    fn bundle(&self, key: &Key) -> Bundle {
        let (status, payload) = self.pair(key, REVISION, true);
        assert_eq!(status, Some(200));
        serde_json::from_value(payload).unwrap()
    }
}

fn read_reply(stream: &mut impl Read) -> (Option<u16>, Value) {
    let mut reply = Vec::new();
    let _ = stream.take(32_768).read_to_end(&mut reply);
    let (status, body) = ended_reply(&reply);
    (
        status,
        body.and_then(|bytes| serde_json::from_slice(bytes).ok())
            .unwrap_or_default(),
    )
}

fn refused(reply: (Option<u16>, Value), error: &str) {
    assert_eq!(reply, (Some(422), json!({"error": error})));
}

fn setup_values(
    guardian: &Guardian,
    key: &Key,
) -> (Manifest, GuardianConfig, [(Key, [u8; 33]); 2]) {
    let others = [(); 2].map(|()| fixture::member());
    let mut spec = fixture::sample();
    spec["coordinator_auth_pubkey"] = json!(hex::encode(key.public_key()));
    let mut members = vec![(guardian.bundle(key), guardian.code.endpoints.clone())];
    let extra_ports = free_ports(2);
    let (host, _) = guardian.code.endpoints[0].rsplit_once(':').unwrap();
    members.extend(others.iter().zip(extra_ports).map(|((key, parent), port)| {
        (
            fixture::bundle(key, *parent),
            vec![format!("{host}:{port}")],
        )
    }));
    let (manifest, config) = fixture::unsigned(&spec, members).unwrap();
    (manifest, config, others)
}

fn endorse(
    guardian: &Guardian,
    dial: &Arc<ClientConfig>,
    manifest: &Manifest,
    config: &GuardianConfig,
    others: &[(Key, [u8; 33]); 2],
) -> (String, Vec<String>) {
    let text = config.render();
    let (status, reply) = guardian.ask(dial, setup::ENDORSE_PATH, &json!({"configuration": text}));
    assert_eq!(status, Some(200), "{reply}");
    let endorsement = reply["endorsement"].as_str().unwrap();
    let signatures = manifest
        .nodes
        .iter()
        .map(|member| {
            let key = others
                .iter()
                .map(|(key, _)| key)
                .find(|key| hex::encode(key.public_key()) == member.signing_pubkey);
            key.map_or_else(
                || endorsement.to_owned(),
                |key| {
                    let message = manifest.endorsement_digest(member).unwrap();
                    hex::encode(key.sign(&message).unwrap())
                },
            )
        })
        .collect();
    (hex::encode(setup::check_digest(&text)), signatures)
}

#[test]
fn a_guardian_that_may_lock_no_memory_ends() {
    let backend = Backend::new();
    let endpoint = format!("127.0.0.1:{}", free_ports(1)[0]);
    let mut child = process(&endpoint, backend.addr, &[]);
    // Keep stdin open until the limit is set. A planted lock failure then reaches the screen.
    let id = Pid::from_child(&child);
    prlimit(
        Some(id),
        Resource::Memlock,
        Rlimit {
            current: Some(0),
            maximum: Some(0),
        },
    )
    .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"user:pass\n")
        .unwrap();
    let until = Instant::now() + WAIT;
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            assert_eq!(status.code(), Some(128));
            let output = child.wait_with_output().unwrap();
            assert!(output.stdout.is_empty());
            assert!(String::from_utf8_lossy(&output.stderr).contains("no locked memory"));
            break;
        }
        if Instant::now() >= until {
            let _ = child.kill();
            let _ = child.wait();
            panic!("the guardian survived without locked memory");
        }
        thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn pairing_is_bound_for_the_life_of_the_guardian() {
    let backend = Backend::new();
    let endpoint = format!("127.0.0.1:{}", free_ports(1)[0]);
    let key = Key::generate().unwrap();
    let other = Key::generate().unwrap();
    let first = Guardian::new(&endpoint, backend.addr, &[]);
    let dial = first.dial(&key);
    assert_eq!(first.ask(&dial, setup::ENDORSE_PATH, &json!({})).0, None);
    assert_eq!(first.ask(&dial, "/healthz", &json!({})).0, Some(404));
    refused(
        first.ask(
            &dial,
            setup::PAIR_PATH,
            &json!({
                "protocol_version": REVISION, "secret": hex::encode(&first.code.secret[..]),
                "coordinator_auth_pubkey": hex::encode(other.public_key()),
            }),
        ),
        "certificate",
    );
    assert_eq!(first.pair(&key, REVISION, false).0, None);
    refused(first.pair(&key, REVISION - 1, true), "protocol-version");
    let initial = first.pair(&key, REVISION, true);
    assert_eq!(first.pair(&key, REVISION, true), initial);
    assert_eq!(first.pair(&other, REVISION, false).0, None);
    refused(first.pair(&other, REVISION, true), "paired");
    let bundle: Bundle = serde_json::from_value(initial.1).unwrap();
    let parent = hex::decode(bundle.parent_pubkey)
        .unwrap()
        .try_into()
        .unwrap();
    let (first_child, chain) = public_child(&parent, &GUARDIAN_CHAIN_CODE, 0).unwrap();
    assert_eq!(
        bundle.signing_pubkey,
        hex::encode(public_child(&first_child, &chain, 0).unwrap().0)
    );
    let (initial_key, initial_secret) = (first.code.tls_key, first.code.secret.clone());
    drop(first);
    let replacement = Guardian::new(&endpoint, backend.addr, &[]);
    assert_ne!(replacement.code.tls_key, initial_key);
    assert!(replacement.code.secret[..] != initial_secret[..]);
    assert_ne!(
        replacement.bundle(&key).signing_pubkey,
        bundle.signing_pubkey
    );
}

#[test]
fn setup_routes_apply_bounds_and_authorization_before_the_body() {
    let backend = Backend::new();
    let endpoint = format!("127.0.0.1:{}", free_ports(1)[0]);
    let guardian = Guardian::new(&endpoint, backend.addr, &[]);
    let coordinator = Key::generate().unwrap();
    guardian.bundle(&coordinator);
    let good = guardian.dial(&coordinator);
    let bad = guardian.dial(&Key::generate().unwrap());
    let raw = |dial: &Arc<ClientConfig>, request: &str| {
        let mut link = guardian.connect(Arc::clone(dial));
        link.write_all(request.as_bytes()).unwrap();
        read_reply(&mut link)
    };
    assert_eq!(raw(&bad, "POST /setup/prepare HTTP/1.1\r\n\r\n").0, None);
    assert_eq!(
        raw(&good, "GET /setup/prepare HTTP/1.1\r\n\r\n").0,
        Some(405)
    );
    for (path, limit) in [
        (setup::PAIR_PATH, 4_096),
        (setup::ENDORSE_PATH, 1_048_576),
        (setup::PREPARE_PATH, 16_384),
        (setup::START_PATH, 4_096),
    ] {
        let head = format!("POST {path} HTTP/1.1\r\nContent-Type: application/json\r\n");
        let body = " ".repeat(limit);
        assert_eq!(
            raw(
                &good,
                &format!("{head}Content-Length: {limit}\r\n\r\n{body}")
            ),
            (Some(400), json!({"error": "malformed"}))
        );
        assert_eq!(
            raw(
                &good,
                &format!("{head}Content-Length: {}\r\n\r\n", limit + 1)
            ),
            (Some(413), json!({"error": "too-large"}))
        );
        for tail in [
            "\r\n",
            "Content-Length: abc\r\n\r\n",
            "Content-Length: 2\r\nContent-Length: 2\r\n\r\n",
            "Content-Length: 2\r\nContent-Type: application/json\r\n\r\n{}",
        ] {
            assert_eq!(
                raw(&good, &format!("{head}{tail}")),
                (Some(400), json!({"error": "malformed"}))
            );
        }
    }
    let path = setup::START_PATH;
    let body = format!(
        "{{\"attempt\":\"{}\",\"attempt\":\"{}\"}}",
        "00".repeat(32),
        "01".repeat(32)
    );
    let repeated = format!("POST {path} HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len());
    assert_eq!(
        raw(&good, &repeated),
        (Some(400), json!({"error": "malformed"}))
    );

    assert_eq!(
        raw(
            &bad,
            "GET /unknown HTTP/1.1\r\nX-Test: bad\u{7f}value\r\n\r\n"
        ),
        (Some(400), json!({"error": "malformed"}))
    );
    let mut ended = guardian.connect(Arc::clone(&bad));
    ended.write_all(b"POST /setup/pair HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 400\r\n\r\n{").unwrap();
    ended.conn.send_close_notify();
    ended.flush().unwrap();
    assert_eq!(
        read_reply(&mut ended),
        (Some(400), json!({"error": "malformed"}))
    );

    let mut partial = guardian.connect(Arc::clone(&bad));
    partial.write_all(b"POST /setup/pair HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 400\r\n\r\n{").unwrap();
    assert_eq!(guardian.pair(&coordinator, REVISION, true).0, Some(200));
    partial
        .sock
        .set_read_timeout(Some(Duration::from_secs(32)))
        .unwrap();
    assert_eq!(
        read_reply(&mut partial),
        (Some(408), json!({"error": "timeout"}))
    );
    let _ = partial.sock.shutdown(Shutdown::Both);
}

#[test]
fn only_the_latest_endorsement_and_preparation_can_start() {
    let backend = Backend::new();
    let endpoint = format!("127.0.0.1:{}", free_ports(1)[0]);
    let guardian = Guardian::new(
        &endpoint,
        backend.addr,
        &["--allow-weak-kdf", "--escape-credential"],
    );
    let key = Key::generate().unwrap();
    let dial = guardian.dial(&key);
    let (manifest, mut config, others) = setup_values(&guardian, &key);
    config.escape_operator = Some(policy_fed::rev5::EscapeOperator {
        recipient: 7,
        endpoint: "127.0.0.1:9100".into(),
        tls_pubkey_hex: None,
    });
    let (old_check, old_signatures) = endorse(&guardian, &dial, &manifest, &config, &others);
    let attempt = "61".repeat(32);
    let later = "62".repeat(32);
    let ready = |check: &str, signatures: &[String], attempt: &str| {
        json!({
            "check": check, "attempt": attempt, "endorsements": signatures,
            "normal_pin": "normal-fixture-pin", "duress_pin": "different-fixture-pin",
        })
    };
    let prepare = |request: &Value| guardian.ask(&dial, setup::PREPARE_PATH, request);
    let start =
        |attempt: &str| guardian.ask(&dial, setup::START_PATH, &json!({"attempt": attempt}));
    let accepted = |attempt: &str| (Some(200), json!({"ready": attempt}));
    refused(start(&attempt), "attempt");
    assert_eq!(
        prepare(&ready(&old_check, &old_signatures, &attempt)),
        accepted(&attempt)
    );
    let mut last = (old_check, old_signatures);
    let changes: [fn(&mut GuardianConfig); 8] = [
        |config| config.hold_secs += 1,
        |config| config.max_commitment_age_secs -= 1,
        |config| config.combine_slack_secs = Some(config.combine_slack() + 1),
        |config| config.duress_delay_secs += 1,
        |config| config.epsilon_secs = Some(config.epsilon() + 1),
        |config| config.delivery_horizon_secs = Some(config.delivery_horizon() + 1),
        |config| config.pin_attempt_budget.lockout_secs += 1,
        |config| config.escape_operator.as_mut().unwrap().endpoint = "127.0.0.1:9101".into(),
    ];
    for change in changes {
        change(&mut config);
        let (check, signatures) = endorse(&guardian, &dial, &manifest, &config, &others);
        assert_ne!(check, last.0);
        assert_eq!(signatures, last.1);
        refused(start(&attempt), "attempt");
        refused(prepare(&ready(&last.0, &last.1, &attempt)), "check");
        last = (check, signatures);
    }
    let (check, signatures) = last;

    let good = ready(&check, &signatures, &later);
    let mut unseen = good.clone();
    unseen["check"] = json!("aa".repeat(32));
    let mut bad_signature = good.clone();
    bad_signature["endorsements"][0] = json!("00");
    let mut long_pin = good.clone();
    long_pin["normal_pin"] = json!("a".repeat(64));
    let mut equal = good.clone();
    equal["duress_pin"] = equal["normal_pin"].clone();
    let mut bearer = good.clone();
    bearer["read_credential"] = json!("ab".repeat(32));
    for (bad, reason) in [
        (unseen, "check"),
        (bad_signature, "endorsement"),
        (long_pin, "pins"),
        (equal, "pins"),
        (bearer, "read-credential"),
    ] {
        assert_eq!(prepare(&good), accepted(&later));
        refused(prepare(&bad), reason);
        refused(start(&later), "attempt");
    }
    let mut wrong_chain = backend.info.lock().unwrap().clone();
    wrong_chain["signet_challenge"] = json!(PUBLIC_SIGNET_CHALLENGE);
    let regtest = std::mem::replace(&mut *backend.info.lock().unwrap(), wrong_chain);
    refused(prepare(&good), "backend");
    *backend.info.lock().unwrap() = regtest;
    backend.pause.store(true, Ordering::Release);
    thread::scope(|scope| {
        let pending = scope.spawn(|| prepare(&good));
        let until = Instant::now() + WAIT;
        while !backend.waiting.load(Ordering::Acquire) && Instant::now() < until {
            thread::sleep(Duration::from_millis(5));
        }
        let busy = start(&later);
        backend.pause.store(false, Ordering::Release);
        assert_eq!(busy, (Some(503), json!({"error": "busy"})));
        assert_eq!(pending.join().unwrap(), accepted(&later));
    });

    let mut malformed = good.clone();
    malformed["attempt"] = json!("bad hex");
    assert_eq!(
        prepare(&malformed),
        (Some(400), json!({"error": "malformed"}))
    );
    refused(start(&attempt), "attempt");
    assert_eq!(start(&later), (Some(200), json!({"started": later})));
    let plain = |line: &str| {
        let mut link = TcpStream::connect(&endpoint).unwrap();
        link.set_read_timeout(Some(WAIT)).unwrap();
        write!(link, "{line} HTTP/1.1\r\nHost: {endpoint}\r\n\r\n").unwrap();
        read_reply(&mut link)
    };
    let (status, health) = plain("GET /healthz");
    assert_eq!(status, Some(200));
    let health: Health = serde_json::from_value(health).unwrap();
    assert!(health.serving);
    assert_eq!(
        health.setup_attempt,
        hex::encode(setup::attempt_digest(&[0x62; 32]))
    );
    for path in [
        setup::PAIR_PATH,
        setup::ENDORSE_PATH,
        setup::PREPARE_PATH,
        setup::START_PATH,
    ] {
        assert_eq!(plain(&format!("POST {path}")).0, Some(404));
    }
    let screen = guardian.screen.lock().unwrap().join("\n");
    assert!(screen.contains(&setup::check_code(&setup::check_digest(&config.render()))));
    assert!(screen.contains("Bitcoin Core address"));
    assert!(!screen.contains("normal-fixture-pin") && !screen.contains("different-fixture-pin"));
}

/// `MAN-46`: the credential that the coordinator sends at the preparation has no other role. Only a vault
/// with routable endpoints has one, so this needs an address of a private network.
#[test]
#[ignore = "tests/regtest/drill.sh runs this where 192.0.2.11 exists"]
fn a_preparation_refuses_a_read_credential_with_another_role() {
    let backend = Backend::new();
    let endpoint = format!("192.0.2.11:{}", free_ports(1)[0]);
    let guardian = Guardian::new(&endpoint, backend.addr, &["--allow-weak-kdf"]);
    let key = Key::generate().unwrap();
    let dial = guardian.dial(&key);
    let (manifest, mut config, others) = setup_values(&guardian, &key);
    config.read_auth = true;
    let (check, signatures) = endorse(&guardian, &dial, &manifest, &config, &others);
    let attempt = "61".repeat(32);
    let prepare = |credential: String| {
        let request = json!({
            "check": check, "attempt": attempt, "endorsements": signatures, "read_credential": credential,
            "normal_pin": "normal-fixture-pin", "duress_pin": "different-fixture-pin",
        });
        guardian.ask(&dial, setup::PREPARE_PATH, &request)
    };
    for reused in [&key.public_key()[1..], key.secret_bytes()] {
        refused(prepare(hex::encode(reused)), "read-credential");
    }
    assert_eq!(prepare("ab".repeat(32)), (Some(200), json!({"ready": attempt})));
}

#[test]
fn retired_keys_and_a_refused_endorsement_clear_earlier_state() {
    let backend = Backend::new();
    let endpoint = format!("127.0.0.1:{}", free_ports(1)[0]);
    let guardian = Guardian::new(&endpoint, backend.addr, &[]);
    let key = Key::generate().unwrap();
    let dial = guardian.dial(&key);
    let (manifest, config, others) = setup_values(&guardian, &key);
    let (check, signatures) = endorse(&guardian, &dial, &manifest, &config, &others);
    let attempt = "65".repeat(32);
    for key in [
        "node_key_salt",
        "node_key_ops",
        "node_key_mem_kib",
        "pin_normal_hash",
        "pin_duress_hash",
        "pin_slots",
    ] {
        let text = if key == "pin_slots" {
            format!("{}\n[[pin_slots]]\n", config.render())
        } else {
            format!("{key} = 0\n{}", config.render())
        };
        refused(
            guardian.ask(&dial, setup::ENDORSE_PATH, &json!({"configuration": text})),
            "configuration",
        );
        let until = Instant::now() + WAIT;
        while !guardian
            .screen
            .lock()
            .unwrap()
            .iter()
            .any(|line| line.contains(&format!("retired configuration key {key}")))
        {
            assert!(Instant::now() < until, "retired key must be named");
            thread::sleep(Duration::from_millis(5));
        }
    }
    let request = json!({"check": check, "attempt": attempt, "endorsements": signatures,
        "normal_pin": "sample normal", "duress_pin": "sample duress"});
    refused(guardian.ask(&dial, setup::PREPARE_PATH, &request), "check");

    let mut member = config.clone();
    let local = guardian.bundle(&key).signing_pubkey;
    let replacement = (9001..=9004)
        .map(|port| format!("127.0.0.1:{port}"))
        .find(|endpoint| {
            !member
                .channel
                .nodes
                .iter()
                .any(|node| node.endpoints.contains(endpoint))
        })
        .unwrap();
    let node = member
        .channel
        .nodes
        .iter_mut()
        .find(|node| node.signing_pubkey == local)
        .unwrap();
    node.endpoints = vec![replacement];
    member.channel.expected_manifest_hash =
        hex::encode(member.manifest().unwrap().digest().unwrap());
    refused(
        guardian.ask(
            &dial,
            setup::ENDORSE_PATH,
            &json!({"configuration": member.render()}),
        ),
        "member",
    );

    let mut escape = config.clone();
    escape.escape_operator = Some(policy_fed::rev5::EscapeOperator {
        recipient: 1,
        endpoint: "127.0.0.1:9101".into(),
        tls_pubkey_hex: None,
    });
    refused(
        guardian.ask(
            &dial,
            setup::ENDORSE_PATH,
            &json!({"configuration": escape.render()}),
        ),
        "escape-credential",
    );

    let mut other = config;
    other.coordinator_auth_pubkey = hex::encode(Key::generate().unwrap().public_key());
    other.channel.expected_manifest_hash = hex::encode(other.manifest().unwrap().digest().unwrap());
    refused(
        guardian.ask(
            &dial,
            setup::ENDORSE_PATH,
            &json!({"configuration": other.render()}),
        ),
        "coordinator-key",
    );
}

#[test]
fn a_guardian_applies_the_pilot_and_test_override_at_endorsement() {
    let backend = Backend::new();
    let coordinator = Key::generate().unwrap();
    for (flags, expected) in [
        (&[][..], Some("network")),
        (
            &["--pilot-mainnet", "--allow-weak-kdf"][..],
            Some("network"),
        ),
        (&["--pilot-mainnet"][..], None),
    ] {
        let endpoint = format!("127.0.0.1:{}", free_ports(1)[0]);
        let guardian = Guardian::new(&endpoint, backend.addr, flags);
        let dial = guardian.dial(&coordinator);
        let (_, sample, others) = setup_values(&guardian, &coordinator);
        let bundle = guardian.bundle(&coordinator);
        let mut spec = fixture::sample();
        let weak = fixture::on_mainnet(spec["escape_descriptor"].as_str().unwrap());
        fixture::mainnet(&mut spec);
        spec["coordinator_auth_pubkey"] = json!(sample.coordinator_auth_pubkey);
        let mut members = vec![(bundle, vec![endpoint])];
        members.extend(
            others
                .iter()
                .zip(free_ports(2))
                .map(|((key, parent), port)| {
                    (
                        fixture::bundle(key, *parent),
                        vec![format!("127.0.0.1:{port}")],
                    )
                }),
        );
        let (_, config) = fixture::unsigned(&spec, members).unwrap();
        let outcome = guardian.ask(
            &dial,
            setup::ENDORSE_PATH,
            &json!({"configuration": config.render()}),
        );
        if let Some(reason) = expected {
            refused(outcome, reason);
            continue;
        }
        assert_eq!(outcome.0, Some(200), "{:?}", outcome.1);
        // `MAN-51`: a guardian judges the escape wallet itself, whatever the setup that sends it does.
        let mut config = config;
        let weak = policy_btc::rev5::canonical_destination(&weak, true).unwrap();
        let strong = std::mem::replace(&mut config.escape_descriptor, weak.clone());
        *config.allowlist.iter_mut().find(|text| **text == strong).unwrap() = weak;
        config.channel.expected_manifest_hash = hex::encode(config.manifest().unwrap().digest().unwrap());
        let body = json!({"configuration": config.render()});
        refused(guardian.ask(&dial, setup::ENDORSE_PATH, &body), "configuration");
        let until = Instant::now() + WAIT;
        let named = |line: &String| line.contains("it can be spent without a relative lock of fourteen days");
        while !guardian.screen.lock().unwrap().iter().any(named) {
            assert!(Instant::now() < until, "{:?}", guardian.screen.lock().unwrap());
            thread::sleep(Duration::from_millis(5));
        }
    }
}

#[test]
fn a_guardian_never_displays_its_pairing_code_in_a_file() {
    let backend = Backend::new();
    let endpoint = format!("127.0.0.1:{}", free_ports(1)[0]);
    let output = std::env::temp_dir().join(format!("guardian-display-{}", std::process::id()));
    let file = std::fs::File::options()
        .write(true)
        .create_new(true)
        .open(&output)
        .unwrap();
    let mut child = guardian_command(&endpoint, backend.addr, &[])
        .stdout(file)
        .spawn()
        .unwrap();
    let until = Instant::now() + WAIT;
    while child.try_wait().unwrap().is_none() {
        if Instant::now() >= until {
            child.kill().unwrap();
            child.wait().unwrap();
            std::fs::remove_file(&output).unwrap();
            panic!("the guardian accepted a regular pairing display");
        }
        thread::sleep(Duration::from_millis(5));
    }
    let result = child.wait_with_output().unwrap();
    let bytes = std::fs::metadata(&output).unwrap().len();
    std::fs::remove_file(output).unwrap();
    assert_eq!(bytes, 0);
    assert!(String::from_utf8_lossy(&result.stderr).contains("pairing display"));
}

#[test]
fn a_core_login_has_a_4096_byte_bound() {
    let backend = Backend::new();
    for bytes in [4096, 4097] {
        let endpoint = format!("127.0.0.1:{}", free_ports(1)[0]);
        let mut node = process(&endpoint, backend.addr, &[]);
        let mut input = node.stdin.take().unwrap();
        writeln!(input, "user:{}", "p".repeat(bytes - 5)).unwrap();
        drop(input);
        if bytes == 4096 {
            let mut code = Zeroizing::new(String::new());
            BufReader::new(node.stdout.take().unwrap())
                .read_line(&mut code)
                .unwrap();
            let _ = node.kill();
            node.wait().unwrap();
            assert!(Pairing::read(&code).is_ok());
        } else {
            let outcome = node.wait_with_output().unwrap();
            assert!(outcome.stdout.is_empty());
            assert!(
                String::from_utf8_lossy(&outcome.stderr).contains("host secret line is too long")
            );
        }
    }
}
