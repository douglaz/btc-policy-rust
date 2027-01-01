use super::*;
use crate::delivery::Monotonic;
use serde_json::json;
use std::io::Write;
use std::os::fd::AsFd;

#[test]
fn a_start_refuses_missing_and_competing_attempts() {
    let stopped = AtomicBool::new(false);
    let cancelled = AtomicBool::new(false);
    let first_send = OnceLock::new();
    let attempt = "42".repeat(32);
    let hash = hex::encode(setup::attempt_digest(&[42; 32]));
    let window = || StartWindow {
        body: b"unused",
        attempt: &attempt,
        hash: &hash,
        deadline: Instant::now() + Duration::from_secs(1),
        stopped: &stopped,
        first_send: &first_send,
        cancelled: &cancelled,
    };
    let health = |hash: Option<&str>| {
        let mut health = json!({
            "serving": true, "locked_down": false, "last_deadline_tick": null,
            "vault_wallet_serving": false,
        });
        if let Some(hash) = hash {
            health["setup_attempt"] = json!(hash);
        }
        Answer::Accepted(Zeroizing::new(health.to_string()))
    };
    let other = "11".repeat(32);
    let rejected = window()
        .observe(3, |_, _| Answer::Unanswered, |_, _| health(Some(&other)))
        .unwrap_err();
    assert!(rejected.competing && rejected.message.contains("another attempt"));
    let refused = window()
        .observe(
            3,
            |_, _| Answer::Refused("attempt"),
            |_, _| panic!("start was refused"),
        )
        .unwrap_err();
    assert!(refused.competing && refused.message.ends_with(": attempt"));

    let invalid = window()
        .observe(
            3,
            |_, _| Answer::Accepted(Zeroizing::new("not a JSON reply".into())),
            |_, _| panic!("a complete invalid reply must fail without a health read"),
        )
        .unwrap_err();
    assert!(!invalid.competing && invalid.message.ends_with(": unrecognized answer"));

    let expired = StartWindow {
        deadline: Instant::now() + Duration::from_millis(30),
        ..window()
    };
    let mut sent = 0;
    let missing = expired
        .observe(
            3,
            |_, _| {
                sent += 1;
                Answer::Accepted(Zeroizing::new(json!({"started": attempt}).to_string()))
            },
            |_, _| health(None),
        )
        .unwrap_err();
    assert_eq!(sent, 1);
    assert!(!missing.competing && missing.message.contains("no serving health"));

    stopped.store(true, Ordering::Release);
    let mut sent = 0;
    window()
        .observe(
            3,
            |_, _| {
                sent += 1;
                Answer::Busy
            },
            |_, _| Answer::Unanswered,
        )
        .unwrap();
    assert_eq!(sent, 1, "another worker's failure must not skip this start");
}

#[test]
fn the_operator_requires_two_complete_matching_pin_entries() {
    for (input, expected) in [
        ("safety phrase\nsafety phrase\n", true),
        ("safety phrase\nsafety phase\n", false),
        ("one\none", false),
        ("\n\n", false),
        (&format!("{}\n{}\n", "a".repeat(64), "a".repeat(64)), false),
    ] {
        let (read, mut write) = std::io::pipe().unwrap();
        write.write_all(input.as_bytes()).unwrap();
        drop(write);
        let mut out = Vec::new();
        let mut err = Vec::new();
        let mut io = Io {
            input: read.as_fd(),
            out: &mut out,
            err: &mut err,
            at: &|_| {},
            clock: &Monotonic,
        };
        assert_eq!(
            twice(&mut io, "First: ", "Again: ", &AtomicBool::new(false)).is_ok(),
            expected
        );
        assert!(out.is_empty());
        assert!(!String::from_utf8(err).unwrap().contains("safety phrase"));
    }
}

#[test]
fn competing_start_failure_names_the_set_and_read_credentials() {
    let progress = Progress {
        started: true,
        competing: true,
        sealed: true,
        bearers: true,
        ..Progress::default()
    };
    let text = failure_guidance(
        &progress,
        Path::new("vault"),
        Some(Path::new("read-access")),
    );
    assert!(text.contains("only if no other run has said that the vault is ready"));
    assert!(text.contains("DO NOT FUND THIS VAULT. Remove the set at vault/sealed."));
    assert!(text.contains("Remove the read credential file at read-access."));
}

#[test]
fn failed_handshakes_do_not_start_the_serving_clock() {
    let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let seed = random::<32>().unwrap();
    let peer = tls::public_key(&seed).unwrap();
    let key = Key::generate().unwrap();
    let dial = tls::setup_coordinator(&seed, &key, peer).unwrap();
    let access = Guardians::for_setup(
        vec![vec![silent.local_addr().unwrap().to_string()]],
        vec![dial],
    );
    let cancel = Arc::new(AtomicBool::new(false));
    let first = OnceLock::new();
    let end = Instant::now() + Duration::from_millis(60);
    let result = exchange(
        &access,
        0,
        ("POST /setup/start", 0),
        b"{}",
        end,
        &cancel,
        || {
            first.set(Instant::now()).unwrap();
            Some(end)
        },
    );
    assert!(matches!(result, Answer::Unanswered));
    assert!(first.get().is_none());
}

#[test]
fn only_the_public_output_takes_the_shared_parent_setting() {
    let given = ["--out", "vault", "--read-credential-out", "read-access"].map(OsString::from);
    let args = Args::read_with(&given, &["--out", "--read-credential-out"], "", &[]).unwrap();
    let seen = std::cell::RefCell::new(Vec::new());
    let (_, bearer, shared) = output_paths(&args, true, |_, allowed| {
        seen.borrow_mut().push(allowed);
        Ok(allowed)
    })
    .unwrap();
    assert_eq!(*seen.borrow(), [true, false]);
    assert!(shared && bearer.is_some());
    let refused = output_paths(&args, true, |_, allowed| {
        allowed.then_some(true).ok_or_else(|| "no modes".to_owned())
    });
    assert!(matches!(refused, Err(Stop::Refused(text)) if text.contains("does not cover it")));
}

/// `MAN-20`: the request that carries the PINs out lies in locked pages.
#[test]
fn a_preparation_is_encoded_into_locked_pages() {
    let pin = SecretText::hex(&random::<32>().unwrap());
    let request = Preparation {
        check: "",
        attempt: "",
        endorsements: &[],
        normal_pin: pin.text(),
        duress_pin: "other",
        read_credential: None,
    };
    let (body, length) = request.encode().unwrap();
    let text = pin.text().as_bytes();
    let at = body.0[..length]
        .windows(text.len())
        .position(|window| window == text)
        .unwrap();
    let place = body.0[at..].as_ptr() as usize;
    assert!(crate::copies::copies(text).contains(&(place, true)));
}
