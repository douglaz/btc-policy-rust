//! Coordinator phase failures and retries over local setup and serving sockets.

use super::*;
use crate::delivery::Monotonic;
use policy_fed::rev5::setup::Request;
use rustls::{ServerConnection, StreamOwned};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::os::fd::AsFd;
use std::sync::{Arc, Mutex};

#[path = "../../tests/support/mod.rs"]
mod fixture;

#[derive(Default)]
struct Progress {
    refuse: Option<(usize, &'static str)>,
    starts: [usize; 3],
}

struct Federation {
    endpoints: Vec<setup::Pairing>,
    progress: Arc<Mutex<Progress>>,
    stop: Arc<AtomicBool>,
    workers: Vec<thread::JoinHandle<()>>,
}

impl Federation {
    fn new() -> Self {
        let progress = Arc::new(Mutex::new(Progress::default()));
        let stop = Arc::new(AtomicBool::new(false));
        let mut keys = [(); 3].map(|()| Key::generate().unwrap());
        keys.sort_by_key(Key::public_key);
        let mut endpoints = Vec::new();
        let mut workers = Vec::new();
        for (node, key) in keys.into_iter().enumerate() {
            let seed = random::<32>().unwrap();
            let tls = tls::setup_listener(&seed).unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            endpoints.push(setup::Pairing {
                endpoints: vec![listener.local_addr().unwrap().to_string()],
                tls_key: tls::public_key(&seed).unwrap(),
                secret: Zeroizing::new(random().unwrap()),
            });
            let (progress, stop) = (Arc::clone(&progress), Arc::clone(&stop));
            workers.push(thread::spawn(move || {
                let mut serving = None;
                while !stop.load(Ordering::Acquire) {
                    let Ok((socket, _)) = listener.accept() else {
                        thread::sleep(Duration::from_millis(5));
                        continue;
                    };
                    let wait = Some(Duration::from_secs(3));
                    socket.set_read_timeout(wait).unwrap();
                    socket.set_write_timeout(wait).unwrap();
                    let mut first = [0];
                    if socket.peek(&mut first).ok() != Some(1) {
                        continue;
                    }
                    if first[0] == b'G' {
                        if let Some(hash) = serving {
                            let mut socket = BufReader::new(socket);
                            let _ = read_request(&mut socket);
                            let _ = write_reply(socket.get_mut(), 200, json!({
                                "serving": true, "locked_down": false, "last_deadline_tick": null,
                                "setup_attempt": hex::encode(hash), "vault_wallet_serving": false,
                            }));
                        }
                        continue;
                    }
                    let Ok(connection) = ServerConnection::new(Arc::clone(&tls)) else {
                        continue;
                    };
                    let mut socket = BufReader::new(StreamOwned::new(connection, socket));
                    let Some((path, body)) = read_request(&mut socket) else { continue };
                    let Some(request) = Request::decode(&path, &body) else { continue };
                    let mut state = progress.lock().unwrap();
                    let (status, reply) = match request {
                        Request::Pair(..) if state.refuse == Some((node, PAIR_PATH)) => (422, json!({"error": "certificate"})),
                        Request::Endorse(_) if state.refuse == Some((node, ENDORSE_PATH)) => (422, json!({"error": "configuration"})),
                        Request::Prepare(..) if state.refuse == Some((node, PREPARE_PATH)) => (422, json!({"error": "backend"})),
                        Request::Pair(..) => (200, json!(fixture::bundle(&key, None))),
                        Request::Endorse(request) => {
                            let config = policy_fed::rev5::GuardianConfig::parse(&request.configuration).unwrap();
                            let manifest = config.manifest().unwrap();
                            let digest = manifest.endorsement_digest(&manifest.nodes[node]).unwrap();
                            (200, json!({"endorsement": hex::encode(key.sign(&digest).unwrap())}))
                        }
                        Request::Prepare(_, _, attempt, _) => (200, json!({"ready": hex::encode(attempt)})),
                        Request::Start(attempt) => {
                            state.starts[node] += 1;
                            if node == 1 && state.starts[node] == 1 {
                                continue;
                            }
                            serving = Some(setup::attempt_digest(&attempt));
                            if node == 0 {
                                continue;
                            }
                            (200, json!({"started": hex::encode(attempt)}))
                        }
                    };
                    drop(state);
                    let _ = write_reply(socket.get_mut(), status, reply);
                    socket.get_mut().conn.send_close_notify();
                    let _ = socket.get_mut().flush();
                }
            }));
        }
        Self {
            endpoints,
            progress,
            stop,
            workers,
        }
    }
}

impl Drop for Federation {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        for worker in self.workers.drain(..) {
            worker.join().unwrap();
        }
    }
}

fn read_request(stream: &mut impl BufRead) -> Option<(String, Zeroizing<Vec<u8>>)> {
    let mut line = String::new();
    stream.read_line(&mut line).ok()?;
    let path = line.split_ascii_whitespace().nth(1)?.to_owned();
    let mut length = 0;
    loop {
        line.clear();
        if stream.read_line(&mut line).ok()? <= 2 {
            break;
        }
        if let Some(bytes) = line.to_ascii_lowercase().strip_prefix("content-length:") {
            length = bytes.trim().parse::<usize>().ok()?;
        }
    }
    if length > 1_048_576 {
        return None;
    }
    let mut bytes = Zeroizing::new(vec![0; length]);
    stream.read_exact(&mut bytes).ok()?;
    Some((path, bytes))
}

fn write_reply(socket: &mut impl Write, status: u16, body: Value) -> std::io::Result<()> {
    let body = body.to_string();
    write!(
        socket,
        "HTTP/1.1 {status} Result\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )?;
    socket.flush()
}

#[test]
fn setup_publishes_one_complete_set_and_retries_until_every_guardian_serves() {
    let federation = Federation::new();
    let root = std::env::temp_dir().join(format!(
        "setup-phases-{}",
        hex::encode(random::<8>().unwrap())
    ));
    fs::create_dir(&root).unwrap();
    let key = Key::generate().unwrap();
    let credential = root.join("coordinator.key");
    crate::rev5::create_secret(&credential, &key.secret_bytes()).unwrap();
    let mut spec = fixture::sample();
    spec["coordinator_auth_pubkey"] = json!(hex::encode(key.public_key()));
    let mut encoded = Zeroizing::new(spec.to_string());
    assert!(encoded.ends_with('}'));
    // Encode the codes directly into the anonymous input instead of adding them to a JSON value.
    let feed = || {
        let (read, mut write) = std::io::pipe().unwrap();
        let before = encoded.strip_suffix('}').unwrap();
        let (first, last) = before.split_once("\"guardians\":[]").unwrap();
        write.write_all(first.as_bytes()).unwrap();
        write.write_all(b"\"guardians\":[").unwrap();
        for (i, code) in federation.endpoints.iter().enumerate() {
            if i != 0 {
                write.write_all(b",").unwrap();
            }
            serde_json::to_writer(&mut write, code.code().as_str()).unwrap();
        }
        write!(write, "]{last}}}").unwrap();
        read
    };
    let output = root.join("vault");
    let run = |output: &Path, pin: &str, at: &dyn Fn(At)| {
        let spec = feed();
        let (read, mut input) = std::io::pipe().unwrap();
        writeln!(input, "yes\nyes\n{pin}\n{pin}\nsecond entry\nsecond entry").unwrap();
        drop(input);
        let path = format!("/proc/self/fd/{}", std::os::fd::AsRawFd::as_raw_fd(&spec));
        let args = [
            "--key",
            credential.to_str().unwrap(),
            "--out",
            output.to_str().unwrap(),
            "--input",
            &path,
        ]
        .map(OsString::from);
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let mut io = Io {
            input: read.as_fd(),
            out: &mut out,
            err: &mut err,
            at,
            clock: &Monotonic,
        };
        let code = setup(&args, &mut io);
        (
            code,
            String::from_utf8(out).unwrap(),
            String::from_utf8(err).unwrap(),
        )
    };
    for (phase, reason) in [
        (PAIR_PATH, "certificate"),
        (ENDORSE_PATH, "configuration"),
        (PREPARE_PATH, "backend"),
    ] {
        for guardian in 0..3 {
            federation.progress.lock().unwrap().refuse = Some((guardian, phase));
            let (code, _, screen) = run(&output, "first pass", &|_| {});
            let step = phase.rsplit('/').next().unwrap();
            assert_eq!(code, 1, "{screen}");
            assert!(
                screen.contains(&format!("guardian {guardian} {step}: {reason}")),
                "{screen}"
            );
            assert!(!output.exists());
            assert_eq!(federation.progress.lock().unwrap().starts, [0; 3]);
        }
    }
    federation.progress.lock().unwrap().refuse = None;
    for (name, interrupt) in [("before", At::Publishing), ("after", At::Sending)] {
        let stopped = root.join(name);
        let failed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            run(&stopped, "interrupted", &|at| {
                if at == interrupt {
                    std::panic::panic_any(at);
                }
            })
        }))
        .unwrap_err();
        assert_eq!(failed.downcast_ref::<At>(), Some(&interrupt));
        let sealed = stopped.join("sealed");
        if interrupt == At::Publishing {
            assert!(!sealed.exists());
        } else {
            assert!(check_backup(&sealed, None).is_ok());
        }
        assert_eq!(federation.progress.lock().unwrap().starts, [0; 3]);
    }
    let (code, shown, screen) = run(&output, "another first pass", &|_| {});
    assert_eq!(code, 0, "{screen}");
    assert!(shown.contains("Vault is ready."));
    assert_eq!(federation.progress.lock().unwrap().starts, [1, 2, 1]);
    assert!(check_backup(&output.join("sealed"), None).is_ok());
    fs::remove_dir_all(root).unwrap();
    encoded.zeroize();
}
