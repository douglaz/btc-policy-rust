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
    wrong_parent: Option<usize>,
    interrupt: Option<Arc<AtomicBool>>,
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
        let mut keys = [(); 3].map(|()| fixture::member());
        keys.sort_by_key(|(key, _)| key.public_key());
        let mut endpoints = Vec::new();
        let mut workers = Vec::new();
        for (node, (key, parent)) in keys.into_iter().enumerate() {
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
                        Request::Pair(..) => {
                            let parent = if state.wrong_parent == Some(node) { key.public_key() } else { parent };
                            (200, json!(fixture::bundle(&key, parent)))
                        }
                        Request::Endorse(request) => {
                            serving = None;
                            let config = policy_fed::rev5::GuardianConfig::parse(&request.configuration).unwrap();
                            let manifest = config.manifest().unwrap();
                            let digest = manifest.endorsement_digest(&manifest.nodes[node]).unwrap();
                            (200, json!({"endorsement": hex::encode(key.sign(&digest).unwrap())}))
                        }
                        Request::Prepare(_, _, attempt, _) => (200, json!({"ready": hex::encode(attempt)})),
                        Request::Start(attempt) => {
                            state.starts[node] += 1;
                            if let Some(cancelled) = &state.interrupt {
                                cancelled.store(true, Ordering::Release);
                            }
                            if node == 1 && state.starts[node] == 1 {
                                let _ = socket.get_mut().write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 80\r\n\r\n{");
                                let _ = socket.get_mut().flush();
                                continue;
                            }
                            serving = Some(setup::attempt_digest(&attempt));
                            if node == 0 {
                                let _ = socket.get_mut().write_all(b"HTTP/1.1 200 OK\r\n");
                                let _ = socket.get_mut().flush();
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
    let cancelled = Arc::new(AtomicBool::new(false));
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
        let code = execute(&args, &mut io, &cancelled);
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
    federation.progress.lock().unwrap().wrong_parent = Some(1);
    let (code, _, screen) = run(&output, "unused", &|_| {});
    assert_eq!(code, 1, "{screen}");
    assert!(screen.contains("guardian 1 parent key"), "{screen}");
    assert!(screen.contains("/0/0 child differs"), "{screen}");
    assert!(!output.exists());
    federation.progress.lock().unwrap().wrong_parent = None;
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
    let before = root.join("signal-before");
    let (code, _, screen) = run(&before, "early signal", &|at| {
        if at == At::Sending {
            cancelled.store(true, Ordering::Release);
        }
    });
    assert_eq!(code, 1, "{screen}");
    assert!(screen.contains("No guardian was started."));
    assert!(!screen.contains("Stop every guardian"));
    assert_eq!(federation.progress.lock().unwrap().starts, [0; 3]);
    cancelled.store(false, Ordering::Release);

    let (code, shown, screen) = run(&output, "another first pass", &|_| {});
    assert_eq!(code, 0, "{screen}");
    assert!(shown.contains("Vault is ready."));
    assert_eq!(federation.progress.lock().unwrap().starts, [1, 2, 1]);
    assert!(check_backup(&output.join("sealed"), None).is_ok());
    // Last, because a guardian can still be at a start of this run when it has ended.
    federation.progress.lock().unwrap().starts = [0; 3];
    federation.progress.lock().unwrap().interrupt = Some(Arc::clone(&cancelled));
    let after = root.join("signal-after");
    let (code, shown, screen) = run(&after, "late signal", &|_| {});
    assert_eq!(code, 1, "{screen}");
    assert!(!shown.contains("Vault is ready."));
    assert!(screen.contains("Stop every guardian"), "{screen}");
    assert!(screen.contains("only if no other run has said"), "{screen}");
    assert!(screen.contains("DO NOT FUND THIS VAULT"));
    assert!(screen.contains(after.join("sealed").to_str().unwrap()));
    {
        let state = federation.progress.lock().unwrap();
        assert_ne!(state.starts, [0; 3]);
    }
    fs::remove_dir_all(root).unwrap();
    encoded.zeroize();
}

/// `MAN-36`: a guardian that another run has started answers this run's start with no setup at all. Its
/// health still names the other run, and this run must not say that nothing was started.
#[test]
fn a_run_that_reaches_no_setup_still_finds_the_run_that_won() {
    let mut members = [(); 3].map(|()| fixture::member());
    members.sort_by_key(|(key, _)| key.public_key());
    let listeners = [(); 3].map(|()| TcpListener::bind("127.0.0.1:0").unwrap());
    let endpoints: Vec<_> = listeners
        .iter()
        .map(|listener| vec![listener.local_addr().unwrap().to_string()])
        .collect();
    let bundles = members
        .iter()
        .zip(&endpoints)
        .map(|((key, parent), place)| (fixture::bundle(key, *parent), place.clone()))
        .collect();
    let (manifest, _) = fixture::unsigned(&fixture::sample(), bundles).unwrap();
    let checked = manifest.validate(false).unwrap();
    let serving = Guardians::new(&manifest, &checked, None, vec![]).unwrap();
    let key = Key::generate().unwrap();
    let peer = tls::public_key(&random().unwrap()).unwrap();
    let dial = [(); 3].map(|()| tls::setup_coordinator(&[7; 32], &key, peer).unwrap());
    let pairing = Guardians::for_setup(endpoints, dial.to_vec());
    for listener in listeners {
        thread::spawn(move || {
            while let Ok((socket, _)) = listener.accept() {
                let mut first = [0];
                if socket.peek(&mut first).ok() == Some(1) && first[0] == b'G' {
                    let mut socket = BufReader::new(socket);
                    let _ = read_request(&mut socket);
                    let _ = write_reply(socket.get_mut(), 200, json!({
                        "serving": true, "locked_down": false, "last_deadline_tick": null,
                        "setup_attempt": "11".repeat(32), "vault_wallet_serving": false,
                    }));
                }
            }
        });
    }
    let first_send = OnceLock::new();
    let hash = hex::encode(setup::attempt_digest(&[42; 32]));
    let cancelled = Arc::new(AtomicBool::new(false));
    let lost = start_all(
        &[0, 1, 2], &pairing, &serving, b"{}", &[42; 32], &hash, &first_send, &cancelled,
    )
    .unwrap_err();
    assert!(lost.competing && lost.message.contains("another attempt"), "{}", lost.message);
    assert!(first_send.get().is_none());
    let progress = super::Progress { competing: true, sealed: true, ..Default::default() };
    let text = failure_guidance(&progress, Path::new("vault"), None);
    assert!(text.starts_with("Another setup reached a guardian."), "{text}");
    assert!(!text.contains("No guardian was started"));
}

#[test]
fn a_silent_first_tls_endpoint_leaves_time_for_the_next_exchange() {
    let silent = TcpListener::bind("127.0.0.1:0").unwrap();
    let answering = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoints = vec![vec![
        silent.local_addr().unwrap().to_string(),
        answering.local_addr().unwrap().to_string(),
    ]];
    let seed = random::<32>().unwrap();
    let peer = tls::public_key(&seed).unwrap();
    let tls = tls::setup_listener(&seed).unwrap();
    let client =
        tls::setup_coordinator(&random().unwrap(), &Key::generate().unwrap(), peer).unwrap();
    let guardians = Guardians::for_setup(endpoints, vec![client]);
    answering.set_nonblocking(true).unwrap();
    let worker = thread::spawn(move || {
        for expected in ["/setup/pair", "/healthz"] {
            let until = Instant::now() + Duration::from_secs(3);
            let socket = loop {
                if let Ok((socket, _)) = answering.accept() {
                    break socket;
                }
                assert!(
                    Instant::now() < until,
                    "the second endpoint never received a connection"
                );
                thread::sleep(Duration::from_millis(5));
            };
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut stream = BufReader::new(StreamOwned::new(
                ServerConnection::new(Arc::clone(&tls)).unwrap(),
                socket,
            ));
            assert_eq!(read_request(&mut stream).unwrap().0, expected);
            write_reply(stream.get_mut(), 200, json!({})).unwrap();
            stream.get_mut().conn.send_close_notify();
            stream.get_mut().flush().unwrap();
        }
    });
    let cancelled = Arc::new(AtomicBool::new(false));
    for (line, bytes) in [
        ("POST /setup/pair", b"{}".as_slice()),
        ("GET /healthz", b"".as_slice()),
    ] {
        let deadline = Instant::now() + Duration::from_millis(1_200);
        let answer = exchange(
            &guardians,
            0,
            (line, 0),
            bytes,
            deadline,
            &cancelled,
            || Some(deadline),
        );
        assert!(matches!(answer, Answer::Accepted(_)));
    }
    worker.join().unwrap();
}

#[test]
fn a_loopback_health_retry_uses_the_next_endpoint() {
    let silent = TcpListener::bind("127.0.0.1:0").unwrap();
    let answering = TcpListener::bind("127.0.0.1:0").unwrap();
    answering.set_nonblocking(true).unwrap();
    let mut members = [(); 3].map(|()| fixture::member());
    members.sort_by_key(|(key, _)| key.public_key());
    let destinations = [
        vec![
            silent.local_addr().unwrap().to_string(),
            answering.local_addr().unwrap().to_string(),
        ],
        vec!["127.0.0.1:19001".to_owned()],
        vec!["127.0.0.1:19002".to_owned()],
    ];
    let bundles = members
        .iter()
        .zip(destinations)
        .map(|((key, parent), endpoints)| (fixture::bundle(key, *parent), endpoints))
        .collect();
    let (manifest, _) = fixture::unsigned(&fixture::sample(), bundles).unwrap();
    let checked = manifest.validate(false).unwrap();
    let access = Guardians::new(&manifest, &checked, None, vec![]).unwrap();
    let hash = "ea".repeat(32);
    let observed = hash.clone();
    let peer = thread::spawn(move || {
        let until = Instant::now() + Duration::from_secs(3);
        let mut stream = loop {
            if let Ok((socket, _)) = answering.accept() {
                break BufReader::new(socket);
            }
            assert!(
                Instant::now() < until,
                "the second health endpoint did not get a request"
            );
            thread::sleep(Duration::from_millis(5));
        };
        stream
            .get_ref()
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        assert_eq!(read_request(&mut stream).unwrap().0, "/healthz");
        write_reply(
            stream.get_mut(),
            200,
            json!({
                "serving": true, "locked_down": false, "last_deadline_tick": null,
                "setup_attempt": observed, "vault_wallet_serving": false,
            }),
        )
        .unwrap();
    });
    let attempt = "00".repeat(32);
    let cancelled = Arc::new(AtomicBool::new(false));
    let window = StartWindow {
        body: b"",
        attempt: &attempt,
        hash: &hash,
        deadline: Instant::now() + Duration::from_secs(2),
        first_send: &OnceLock::new(),
        cancelled: &cancelled,
        stopped: &AtomicBool::new(false),
    };
    let mut probes = 0;
    window
        .observe(
            0,
            |_, round| {
                assert_eq!(round, 0, "a known start only needs health reads");
                Answer::Accepted(Zeroizing::new(json!({"started": attempt}).to_string()))
            },
            |_, round| {
                probes += 1;
                assert!(
                    round < 2,
                    "the second endpoint should have settled the start"
                );
                let end = Instant::now() + Duration::from_millis(200);
                exchange(
                    &access,
                    0,
                    ("GET /healthz", round),
                    &[],
                    end,
                    &cancelled,
                    || Some(end),
                )
            },
        )
        .unwrap();
    assert_eq!(probes, 2);
    peer.join().unwrap();
}
