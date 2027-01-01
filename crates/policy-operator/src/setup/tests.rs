use super::*;
use crate::delivery::Monotonic;
use serde_json::json;
use std::io::Write;
use std::os::fd::AsFd;

#[test]
fn a_start_refuses_missing_and_competing_attempts() {
    let stopped = AtomicBool::new(false);
    let attempt = "42".repeat(32);
    let hash = hex::encode(setup::attempt_digest(&[42; 32]));
    let window = || StartWindow {
        body: b"unused",
        attempt: &attempt,
        hash: &hash,
        deadline: Instant::now() + Duration::from_secs(1),
        stopped: &stopped,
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
        .observe(3, |_| Answer::Unanswered, |_| health(Some(&other)))
        .unwrap_err();
    assert!(rejected.competing && rejected.message.contains("another attempt"));
    let refused = window()
        .observe(
            3,
            |_| Answer::Refused("attempt"),
            |_| panic!("start was refused"),
        )
        .unwrap_err();
    assert!(refused.competing && refused.message.ends_with(": attempt"));

    let expired = StartWindow {
        deadline: Instant::now() + Duration::from_millis(30),
        ..window()
    };
    let mut sent = 0;
    let missing = expired
        .observe(
            3,
            |_| {
                sent += 1;
                Answer::Accepted(Zeroizing::new(json!({"started": attempt}).to_string()))
            },
            |_| health(None),
        )
        .unwrap_err();
    assert_eq!(sent, 1);
    assert!(!missing.competing && missing.message.contains("no serving health"));

    stopped.store(true, Ordering::Release);
    let mut sent = 0;
    window()
        .observe(
            3,
            |_| {
                sent += 1;
                Answer::Busy
            },
            |_| Answer::Unanswered,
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
        assert_eq!(twice(&mut io, "First: ", "Again: ").is_ok(), expected);
        assert!(out.is_empty());
        assert!(!String::from_utf8(err).unwrap().contains("safety phrase"));
    }
}
