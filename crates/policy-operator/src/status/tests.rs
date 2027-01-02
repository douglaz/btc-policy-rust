//! `status` and `pending` with guardians that answer what the test says.

use crate::delivery::Clock;
use crate::poll::LIMIT;
use crate::submit::tests::Desk;
use serde_json::{json, Value};
use std::os::unix::fs::OpenOptionsExt;
use std::sync::{Arc, Mutex};

/// The wall clock of a held clock at its start.
const NOW: u64 = 1_800_000_000;

/// What a guardian in good health answers to a read of this path.
pub(crate) fn good(path: &str) -> Value {
    match path {
        "/healthz" => json!({"serving": true, "locked_down": false, "last_deadline_tick": NOW - 7,
            "setup_attempt": "ea0092a24c0a9e9940082122aa2bd91b1b46d683838fbaea3d8c230b5c56a34b", "vault_wallet_serving": true, "vault_chain_sync": chain("ready", None), "history_used": 0}),
        "/pending" => json!({"pending": []}),
        _ => json!({"alerts": [], "cursor": 0}),
    }
}

pub(crate) fn chain(state: &str, percent: Option<u8>) -> Value {
    json!({"state": state, "percent": percent, "automatic_escape_chain_ready": state == "ready"})
}

pub(crate) fn id(number: usize) -> String {
    format!("{number:064x}")
}

/// A record that holds these commitments.
pub(crate) fn record(desk: &Desk, ids: &[&str]) -> String {
    let lines = ids.iter().map(|id| json!({"v": 1, "commitment_id": id, "txids": []}).to_string() + "\n");
    let path = desk.path("journal");
    let mut file = std::fs::OpenOptions::new();
    let mut file = file.write(true).create(true).truncate(true).mode(0o600).open(&path).unwrap();
    std::io::Write::write_all(&mut file, lines.collect::<String>().as_bytes()).unwrap();
    path
}

/// A guardian chooses every answer. Whatever it is, `status` calls for attention, keeps to its own words and
/// says the same of the two others.
#[test]
fn one_bad_answer_calls_for_attention_and_costs_one_line() {
    let desk = Desk::new(&[]);
    let journal = record(&desk, &[&id(1)]);
    // The guardian 1 answers this to one path, and well to the others.
    let run = |path: &'static str, answer: Option<(u16, String)>, more: &[&str]| {
        desk.clock.reset();
        desk.reads(move |node, asked| {
            if node == 1 && asked.split('?').next() == Some(path) {
                return answer.clone();
            }
            Some((200, good(asked).to_string()))
        });
        desk.run(&[&["status", "--journal", &journal], more].concat(), "", ("", ""))
    };
    let (status, well, errors) = run("/", None, &[]);
    assert_eq!((status, errors.as_str()), (0, ""), "{well}");
    assert!(well.ends_with("federation: 3 of 3 guardians are live, and 2 have to sign\nstatus: ok\n"), "{well}");
    let well: Vec<_> = well.lines().collect();
    assert_eq!(
        well[1],
        "node 1: serving, not locked down, heartbeat 7 s ago, vault wallet serving, chain view ready for \
         Automatic Escape, history: less than 50 percent used, pending 0, no alerts"
    );

    let health = |name: &str, value: Value| {
        let mut health = good("/healthz");
        health[name] = value;
        ("/healthz", Some((200, health.to_string())))
    };
    let sync = |value: Value| health("vault_chain_sync", value);
    let text = |path: &'static str, body: Value| (path, Some((200, body.to_string())));
    let alert = |kind: &str| {
        let point = format!("{}:0", id(2));
        text("/events", json!({"cursor": 9, "alerts": [
            {"kind": kind, "spend_txid": id(1), "outpoint": point, "script": "00", "more": "CHOSEN"}]}))
    };
    let ids = |count: usize| text("/pending", json!({"pending": (0..count).chain(0..count).map(id).collect::<Vec<_>>()}));
    let unready = "AUTOMATIC ESCAPE: chain readiness not reported";
    let mut without = good("/healthz");
    without.as_object_mut().unwrap().remove("vault_chain_sync");
    for ((path, answer), says, live) in [
        // Nothing comes back, or what comes is no answer of a guardian.
        (("/healthz", None), "node 1: UNREACHABLE, pending 0, no alerts", 2),
        (("/healthz", Some((200, "x".repeat(1 << 20)))), "UNREACHABLE (not a guardian's answer)", 2),
        (("/healthz", Some((599, "CHOSEN".into()))), "UNREACHABLE (an HTTP status that no guardian gives)", 2),
        (("/healthz", Some((401, "CHOSEN".into()))), "UNREACHABLE (HTTP status 401)", 2),
        (health("locked_down", json!("CHOSEN")), "UNREACHABLE (not a guardian's answer)", 2),
        // One bad word of its health.
        (health("serving", json!(false)), "NOT SERVING", 2),
        (health("locked_down", json!(true)), "LOCKED DOWN", 3),
        (health("last_deadline_tick", json!(null)), "NO HEARTBEAT", 2),
        (health("last_deadline_tick", json!(NOW - 61)), "HEARTBEAT OLDER THAN 60 s", 2),
        (health("vault_wallet_serving", json!(false)), "VAULT WALLET NOT SERVING", 3),
        // A chain view that is not ready, or a report that does not agree with itself.
        (sync(chain("scanning", Some(37))), "a full scan is running, 37% done", 3),
        (sync(chain("catching_up", None)), "behind the chain tip", 3),
        (sync(chain("scanning", Some(101))), unready, 3),
        (sync(chain("ready", Some(5))), unready, 3),
        (sync(json!({"state": "stalled", "percent": null, "automatic_escape_chain_ready": true})), unready, 3),
        (sync(chain("CHOSEN", None)), unready, 3),
        (text("/healthz", without), unready, 3),
        // The two other surfaces.
        (("/pending", Some((500, String::new()))), "POISONED", 2),
        (text("/pending", json!({"pending": ["CHOSEN"]})), "PENDING NOT READ (not a guardian's answer)", 2),
        (ids(2), "pending 2, 1 OF THEM NOT IN THE RECORD", 3),
        (ids(513), "pending 512 or more", 3),
        (("/events", None), "ALERTS NOT READ (no answer)", 3),
        (alert("CHOSEN"), "ALERTS NOT READ (not a guardian's answer)", 3),
        (alert("RECOVERY_PATH_SPEND"), "ALERTS: RECOVERY_PATH_SPEND", 3),
    ] {
        let says = says.replace("512 or more", "more than 512, 512 OF THEM NOT IN THE RECORD");
        let (status, out, errors) = run(path, answer, &[]);
        assert_eq!((status, errors.as_str()), (3, ""), "{says}: {out}");
        let lines: Vec<_> = out.lines().collect();
        assert!(lines[1].contains(&says), "{says}: {out}");
        assert_eq!([lines[0], lines[2], lines[4]], [well[0], well[2], "status: ATTENTION"]);
        assert!(lines[3].contains(&format!("{live} of 3 guardians are live")), "{out}");
        assert!(!out.contains("CHOSEN") && !out.contains(&id(1)), "{out}");
    }
    // An age goes no higher than the number that no short PIN reaches.
    let (path, answer) = health("last_deadline_tick", json!(NOW - 513));
    let (status, out, _) = run(path, answer, &["--stale-secs", "1000"]);
    assert!(status == 0 && out.contains("node 1: serving, not locked down, heartbeat older than 512 s,"), "{out}");
    // Without a record nothing is known, and a record that is not there is refused before a guardian is asked.
    let (path, answer) = ids(1);
    run(path, answer, &[]);
    let (status, out, _) = desk.run(&["status"], "", ("", ""));
    assert!(status == 3 && out.contains("pending 1, 1 OF THEM UNKNOWN WITHOUT --journal"), "{out}");
    desk.reads(|_, _| panic!("a guardian was asked"));
    for args in [["status", "--journal", "/none"], ["pending", "--journal", "/none"]] {
        let (status, _, errors) = desk.run(&args, "", ("", ""));
        assert!(status == 1 && errors.contains("the record /none does not exist"), "{errors}");
    }
}

#[test]
fn history_levels_and_successor_warning_use_only_closed_reports() {
    let desk = Desk::new(&[]);
    for (used, other, remaining, exit, text, successor) in [
        (json!(0), "ok", 0, 0, "history: less than 50 percent used", false),
        (json!(50), "ok", 0, 0, "history: 50 percent or more used", false),
        (json!(80), "ok", 0, 3, "history: 80 percent or more used", false),
        (json!(95), "ok", 0, 3, "history: 95 percent or more used", false),
        (json!(80), "ok", 80, 3, "history: 80 percent or more used", true),
        (json!(80), "down", 0, 3, "history: 80 percent or more used", true),
        (json!(80), "locked", 0, 3, "history: 80 percent or more used", true),
        (json!(50), "down", 100, 3, "history: 50 percent or more used", false),
        (json!(79), "ok", 0, 3, "history: not reported", false),
        (json!(100), "ok", 0, 3, "history: not reported", false),
        (json!("80"), "ok", 0, 3, "history: not reported", false),
        (Value::Null, "ok", 0, 3, "history: not reported", false),
    ] {
        desk.clock.reset();
        desk.reads(move |node, path| {
            let mut reply = good(path);
            if path == "/healthz" {
                match node {
                    0 if used.is_null() => { reply.as_object_mut().unwrap().remove("history_used"); }
                    0 => reply["history_used"] = used.clone(),
                    1 if other == "down" => return None,
                    1 => reply["locked_down"] = json!(other == "locked"),
                    2 if remaining == 100 => return None,
                    _ => reply["history_used"] = json!(remaining),
                }
            }
            Some((200, reply.to_string()))
        });
        let (status, out, err) = desk.run(&["status"], "", ("", ""));
        assert_eq!((status, err.as_str()), (exit, ""), "{out}");
        let first = out.lines().next().unwrap();
        assert!(first.split(", ").any(|part| part == text), "{out}");
        if text == "history: not reported" {
            assert!(!["79", "100", "80"].iter().any(|number| first.contains(number)), "{out}");
        }
        assert_eq!(out.contains("The vault needs a successor soon"), successor, "{out}");
    }
}

/// `OPR-52`: only the health of a guardian that is behind is read again, once a second and for 15 seconds, and
/// the last answer decides.
#[test]
fn a_guardian_behind_the_tip_is_asked_again_and_its_last_answer_counts() {
    let desk = Desk::new(&[]);
    // The answers of guardian 1 in turn, and then the last one again.
    let run = |answers: Vec<Option<(&'static str, bool)>>| {
        let asked = Arc::new(Mutex::new([0; 3]));
        let count = Arc::clone(&asked);
        desk.reads(move |node, path| {
            let mut health = good(path);
            if path == "/healthz" {
                let turn = count.lock().unwrap()[node];
                count.lock().unwrap()[node] += 1;
                if node == 1 {
                    let (state, locked) = answers[turn.min(answers.len() - 1)]?;
                    health["vault_chain_sync"] = chain(state, None);
                    health["locked_down"] = json!(locked);
                }
            }
            Some((200, health.to_string()))
        });
        let (status, out, _) = desk.run(&["status"], "", ("", ""));
        let asked = *asked.lock().unwrap();
        (status, asked, out)
    };
    let behind = Some(("catching_up", false));
    let (status, asked, out) = run(vec![behind, behind, None, Some(("ready", false))]);
    assert_eq!((status, asked), (0, [1, 4, 1]), "{out}");
    let (status, asked, out) = run(vec![behind, Some(("ready", true))]);
    assert_eq!((status, asked), (3, [1, 2, 1]), "{out}");
    assert!(out.contains("LOCKED DOWN"), "{out}");
    // At 0, 1, 2 and so on to 15 seconds after the first of the repeated reads.
    let (status, asked, out) = run(vec![behind]);
    assert_eq!((status, asked), (3, [1, 17, 1]), "{out}");
    assert!(out.contains("behind the chain tip"), "{out}");
    let (status, _, out) = run(vec![behind, None]);
    assert!(status == 3 && out.contains("node 1: UNREACHABLE, pending 0, no alerts\n"), "{out}");
}

/// `OPR-53`: an id that the record does not hold has one name at every guardian and is never written.
#[test]
fn pending_shows_who_holds_what_and_writes_no_strange_id() {
    let desk = Desk::new(&[]);
    let journal = record(&desk, &[&id(5)]);
    let run = |lists: [Option<Vec<usize>>; 3]| {
        desk.reads(move |node, _| {
            let ids: Vec<_> = lists[node].as_ref()?.iter().map(|number| id(*number)).collect();
            Some((200, json!({"pending": ids}).to_string()))
        });
        let (status, out, errors) = desk.run(&["pending", "--journal", &journal], "", ("", ""));
        assert_eq!((status, errors.as_str()), (0, ""));
        let strange = out.split_whitespace().map(|word| word.trim_end_matches(':'));
        assert!(strange.filter(|word| word.len() == 64).all(|word| word == id(5)), "{out}");
        out
    };
    let known = id(5);
    assert_eq!(
        run([Some(vec![9, 5, 7, 9]), Some(vec![5]), Some(vec![5, 9])]),
        format!(
            "node 0: pending 3\n  {known}\n  unrecognized 1\n  unrecognized 2\n\
             node 1: pending 1\n  {known}\n\
             node 2: pending 2\n  {known}\n  unrecognized 2\n\
             {known}: agreed across all 3 guardians\n\
             unrecognized 1: DIVERGENT: at node 0, not at node 1, 2. UNRECOGNIZED: not in the record\n\
             unrecognized 2: DIVERGENT: at node 0, 2, not at node 1. UNRECOGNIZED: not in the record\n{}",
            super::UNKNOWN
        )
    );
    // Nothing is agreed while one list is not read.
    let out = run([Some(vec![5]), None, Some(vec![5])]);
    assert!(out.contains("node 1: PENDING NOT READ (no answer)\n"), "{out}");
    assert!(out.ends_with(&format!("{known}: NOT AGREED: at node 0, 2, not read at node 1\n")), "{out}");
    assert!(run([None, Some(vec![]), Some(vec![])]).ends_with("No list that was read has a pending request.\n"));
    // A guardian turns away a second reader. It is asked again once a second, within the time of one read.
    for (refusals, asks, says) in [(3, 4, "pending 1\n"), (99, 10, "PENDING NOT READ (HTTP status 429)\n")] {
        let asked = Arc::new(Mutex::new(0));
        let count = Arc::clone(&asked);
        desk.reads(move |node, _| {
            let mut count = count.lock().unwrap();
            *count += usize::from(node == 1);
            let busy = node == 1 && *count <= refusals;
            Some(if busy { (429, "CHOSEN".into()) } else { (200, json!({"pending": [id(5)]}).to_string()) })
        });
        let (_, out, _) = desk.run(&["pending", "--journal", &journal], "", ("", ""));
        assert!(out.contains(&format!("node 1: {says}")), "{out}");
        assert_eq!(*asked.lock().unwrap(), asks);
    }
    // Each endpoint has that time for itself: one that is silent for all of it takes nothing from the next one.
    let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let two = Desk::with_endpoints(|endpoints| {
        endpoints[1].insert(0, silent.local_addr().unwrap().to_string());
    });
    let clock = two.clock.clone();
    std::thread::spawn(move || silent.incoming().for_each(|_| clock.sleep(LIMIT)));
    let turns = Mutex::new(0);
    two.reads(move |node, _| {
        *turns.lock().unwrap() += usize::from(node == 1);
        let busy = node == 1 && *turns.lock().unwrap() < 4;
        Some(if busy { (429, String::new()) } else { (200, json!({"pending": []}).to_string()) })
    });
    let (_, out, _) = two.run(&["pending", "--journal", &journal], "", ("", ""));
    assert!(out.contains("node 1: pending 0\n"), "{out}");
    assert_eq!(two.clock.wall(), NOW + LIMIT.as_secs() + 3);
    // A list of more than 512 gives no name and takes none from a shorter one.
    let out = run([Some((100..613).chain([5]).collect()), Some(vec![612]), Some(vec![5])]);
    assert!(out.starts_with(&format!(
        "node 0: pending more than 512\n  {known}\n  unrecognized 1\n  and more that are not in the record and \
         are not shown\nnode 1: pending 1\n  unrecognized 1\n"
    )));
    let out = run([Some((100..612).collect()), Some((50..562).collect()), Some(vec![])]);
    assert!(out.contains("unrecognized 512:") && !out.contains("unrecognized 513"), "{out}");
    assert_eq!(out.matches("are not shown").count(), 1, "only node 0 lists the highest ids");

    // The record grows while the guardians are read: what this coordinator sends meanwhile is its own.
    let path = journal.clone();
    desk.reads(move |_, _| {
        let line = json!({"v": 1, "commitment_id": id(8), "txids": []}).to_string() + "\n";
        std::fs::write(&path, line).unwrap();
        Some((200, json!({"pending": [id(8)]}).to_string()))
    });
    let (_, out, _) = desk.run(&["pending", "--journal", &journal], "", ("", ""));
    assert!(out.ends_with(&format!("{}: agreed across all 3 guardians\n", id(8))), "{out}");
}
