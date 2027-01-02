//! `watch` with guardians that answer what the test says at each poll.

use super::*;
use crate::delivery::Clock;
use crate::poll::{read_health, Row, Unread};
use crate::record::Held;
use crate::status::tests::{chain, good, id, record};
use crate::submit::tests::Desk;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::os::unix::fs::PermissionsExt;

const NOW: u64 = 1_800_000_000;
/// The pause of these watches. The repeated reads of one poll take less of the held clock.
const PAUSE: u64 = 1000;

type Reply = Option<(u16, String)>;

fn ok(body: Value) -> Reply {
    Some((200, body.to_string()))
}

/// The health of a guardian at this time, with one member changed.
fn health(now: u64, name: &str, value: Value) -> Reply {
    let mut health = good("/healthz");
    health["last_deadline_tick"] = json!(now - 5);
    health[name] = value;
    ok(health)
}

fn spend(kind: &str, number: usize) -> Value {
    json!({"kind": kind, "spend_txid": id(number), "outpoint": format!("{}:0", id(number)), "script": "00"})
}

fn queue(cursor: u64, alerts: &[Value]) -> Reply {
    ok(json!({"alerts": alerts, "cursor": cursor}))
}

/// What the guardians say at each step. Where `script` says nothing, a guardian is well.
fn script(desk: &Desk, script: impl Fn(u64, usize, &str, u64) -> Option<Reply> + Send + 'static) {
    desk.clock.reset();
    let clock = desk.clock.clone();
    desk.reads(move |node, path| {
        let (now, path) = (clock.wall(), path.split('?').next().unwrap());
        script((now - NOW) / PAUSE, node, path, now).unwrap_or_else(|| match path {
            "/healthz" => health(now, "serving", json!(true)),
            path => ok(good(path)),
        })
    });
}

/// Run one watch. Returns its status, its lines as `state CLASS key: level`, and standard error.
fn run(desk: &Desk, more: &[&str], closes: (&str, &str)) -> (u8, Vec<String>, String) {
    let pause = PAUSE.to_string();
    let (status, out, err) = desk.run(&[&["watch", "--interval", &pause], more].concat(), "", closes);
    assert!(!out.contains("CHOSEN") && !err.contains("CHOSEN"));
    (status, out.lines().filter(|line| line.starts_with('{')).map(short).collect(), err)
}

fn short(line: &str) -> String {
    let line: Value = serde_json::from_str(line).unwrap();
    assert!(!line.to_string().contains(&id(1)[..60]), "{line}");
    assert!(line["at"].as_u64().unwrap() >= NOW);
    let text = |name: &str| line[name].as_str().unwrap().to_owned();
    format!("{} {} {}: {}", text("state"), text("class"), text("key"), text("level"))
}

#[test]
fn history_alarm_changes_level_survives_silence_and_clears() {
    let desk = Desk::new(&[]);
    script(&desk, |step, node, path, now| {
        if node != 1 || path != "/healthz" {
            return None;
        }
        let level = match step {
            1 | 2 => json!(80),
            3 => json!(95),
            4 => json!("CHOSEN"),
            5 => return Some(None),
            _ => json!(50),
        };
        Some(health(now, "history_used", level))
    });
    let (status, lines, errors) = run(&desk, &["--count", "7"], ("", ""));
    assert_eq!((status, errors.as_str()), (3, ""));
    let history: Vec<_> = lines.iter().filter(|line| line.contains("HISTORY_NEARLY_FULL")).collect();
    assert_eq!(history, [
        "raised HISTORY_NEARLY_FULL 1: 80 percent or more",
        "raised HISTORY_NEARLY_FULL 1: 95 percent or more",
        "raised HISTORY_NEARLY_FULL 1: not reported",
        "cleared HISTORY_NEARLY_FULL 1: not reported",
    ]);
}

#[test]
fn every_condition_starts_changes_and_ends_with_a_line() {
    let desk = Desk::new(&[]);
    script(&desk, |step, node, path, now| {
        let garbage = Some((200, "CHOSEN".into()));
        Some(match (step, node, path) {
            (1, 1, "/healthz") => health(now, "locked_down", json!(true)),
            (2 | 3, 1, _) | (3, 2, _) => None,
            (4, 1, "/healthz") => health(now, "vault_chain_sync", chain("scanning", Some(3))),
            (5, 1, "/healthz") => health(now, "vault_chain_sync", json!("CHOSEN")),
            (6, 1, "/events") => garbage,
            (7, 1, "/pending") => Some((500, "CHOSEN".into())),
            (8, 1, "/healthz") => health(now, "last_deadline_tick", json!(null)),
            (9, 1, "/healthz") => health(now, "last_deadline_tick", json!(now - 61)),
            (10, 1, "/healthz") => health(now, "serving", json!(false)),
            _ => return None,
        })
    });
    let (status, lines, errors) = run(&desk, &["--count", "12"], ("", ""));
    assert_eq!((status, errors.as_str()), (3, ""));
    let guardian = "GUARDIAN_UNREACHABLE_OR_STALE";
    let lost = "raised QUORUM_LOSSES_REDUCED federation: 1 lost, a signing quorum remains";
    let expected = [
        "raised LOCKED_DOWN 1: locked down",
        lost,
        &format!("raised {guardian} 1: no answer"),
        "raised QUORUM_LOSSES_REDUCED federation: 2 lost, no signing quorum",
        &format!("raised {guardian} 2: no answer"),
        // Lockdown lasted while the guardian was silent.
        "raised AUTOMATIC_ESCAPE_UNAVAILABLE 1: scanning",
        "cleared LOCKED_DOWN 1: locked down",
        "cleared QUORUM_LOSSES_REDUCED federation: 2 lost, no signing quorum",
        &format!("cleared {guardian} 1: no answer"),
        &format!("cleared {guardian} 2: no answer"),
        "raised AUTOMATIC_ESCAPE_UNAVAILABLE 1: not reported",
        // A guardian whose alerts are not read is still live.
        &format!("raised {guardian} 1: alerts not read"),
        "cleared AUTOMATIC_ESCAPE_UNAVAILABLE 1: not reported",
        lost,
        &format!("raised {guardian} 1: poisoned"),
        &format!("raised {guardian} 1: no heartbeat"),
        &format!("raised {guardian} 1: old heartbeat"),
        &format!("raised {guardian} 1: not serving"),
        "cleared QUORUM_LOSSES_REDUCED federation: 1 lost, a signing quorum remains",
        &format!("cleared {guardian} 1: not serving"),
    ];
    assert_eq!(lines, expected);
    // Nothing to tell is the exit status 0, with a line for each poll.
    script(&desk, |_, _, _, _| None);
    assert_eq!(run(&desk, &["--once"], ("", "")), (0, vec![], String::new()));
}

/// `OPS-75`: only a vault on a network has these rows, and only a row ends the alarm.
#[test]
fn a_failing_link_is_told_until_the_guardian_says_that_it_works() {
    let row = |since: Option<Value>| Row {
        asked: NOW,
        health: since.map_or(Err(Unread::Unreachable), |since| {
            let mut health = good("/healthz");
            health["peers"] = json!([{"member": 1, "ok": since.is_null(), "failing_since": since}]);
            Ok(read_health(&health, &[1]).unwrap())
        }),
        pending: Ok(BTreeSet::new()),
        events: Err(Unread::Unreadable),
        heard: Instant::now(),
    };
    let rules = Rules {
        stale: 60,
        burst: 3,
        window: Duration::from_secs(300),
        needed: 1,
    };
    let mut memory = Memory::new(vec![Default::default(); 2]);
    let mut links = |since: Option<Value>| {
        let rows = [row(since), row(None)];
        let news = memory.assess(&rows, &Held::default(), &rules);
        let own = |news: Vec<(About, Alarm)>| {
            news.into_iter().filter(|((class, _), _)| class.name() == "PEER_DELIVERY_FAILING").map(|((_, key), _)| key).collect()
        };
        (own(news.raised), own(news.cleared))
    };
    let (none, link): (Vec<String>, _) = (vec![], vec!["0,1".to_owned()]);
    assert_eq!(links(Some(Value::Null)), (none.clone(), none.clone()));
    assert_eq!(links(Some(json!(NOW))), (link.clone(), none.clone()));
    assert_eq!(links(None), (none.clone(), none.clone()));
    assert_eq!(links(Some(json!(NOW + 9))), (none.clone(), none.clone()));
    assert_eq!(links(Some(Value::Null)), (none, link));
    // A link without its row would pass for one that works.
    assert!(read_health(&good("/healthz"), &[1]).is_none());
    // So would one whose row contradicts itself (`API-19`).
    let odd = [json!("CHOSEN"), json!(1.5), json!(-1)].map(|since| (json!(false), since));
    let rows = [(json!(true), json!(NOW)), (json!(false), Value::Null), (Value::Null, Value::Null)];
    for (ok, since) in rows.into_iter().chain(odd) {
        let mut health = good("/healthz");
        health["peers"] = json!([{"member": 1, "ok": ok, "failing_since": since}]);
        assert!(read_health(&health, &[1]).is_none(), "{health}");
    }
}

/// The second theft has its own alarm, and a list that is not read hides none.
#[test]
fn every_unrecorded_request_raises_the_alarm_again() {
    let desk = Desk::new(&[]);
    let journal = record(&desk, &[&id(1)]);
    script(&desk, |step, node, path, _| {
        let list = |ids: &[usize]| ok(json!({"pending": ids.iter().map(|number| id(*number)).collect::<Vec<_>>()}));
        Some(match (step, node, path) {
            (0, _, "/pending") => list(&[1]),
            (1 | 3 | 5, 0, "/pending") => list(&[1, 7]),
            (2, 0, "/pending") => Some((429, "CHOSEN".into())),
            (4 | 6, 0, "/pending") => list(&[7, 8]),
            _ => return None,
        })
    });
    let (status, lines, _) = run(&desk, &["--count", "8", "--journal", &journal], ("", ""));
    assert_eq!(status, 3);
    let own: Vec<_> = lines.iter().filter(|line| line.contains("UNREQUESTED")).map(|line| line.split(' ').next().unwrap()).collect();
    // At the steps 1, 4 and 6, and the end at 7.
    assert_eq!(own, ["raised", "raised", "raised", "cleared"], "{lines:?}");
    assert_eq!(lines[0], "raised UNREQUESTED_PENDING_COMMITMENT 0: not in the record");

    // A record that is gone before the first poll has read it. What the start read of it still counts.
    let gone = journal.clone();
    script(&desk, move |_, _, path, _| {
        let _ = std::fs::remove_file(&gone);
        (path == "/pending").then(|| ok(json!({"pending": [id(1)]})))
    });
    let (status, lines, errors) = run(&desk, &["--count", "2", "--journal", &journal], ("", ""));
    assert_eq!((status, lines), (0, vec![]), "{errors}");
    assert_eq!(errors.matches("goes on with what it read of it before").count(), 1, "{errors}");
}

/// `OPR-87`, "Consumed events": told once over a restart, and again if nobody took the line.
#[test]
fn a_spend_is_told_until_a_line_was_taken_and_then_never_again() {
    let desk = Desk::new(&[]);
    let (recovery, strange) = ("RECOVERY_PATH_SPEND", "UNRECOGNIZED_SPEND");
    let journal = record(&desk, &[]);
    // This coordinator sent the transactions 1 and 4.
    let sent = json!({"v": 1, "commitment_id": id(90), "txids": [id(1), id(4)]}).to_string();
    std::fs::write(&journal, sent + "\n").unwrap();
    let own = ["--once", "--journal", &journal];
    let place = Place::new(Path::new(&journal), &desk.live.checked.hash, 3);
    let file = format!("{journal}.{}.watch", &desk.live.manifest.manifest_hash[..16]);
    script(&desk, move |_, node, path, _| {
        (path == "/events").then(|| match node {
            0 => queue(3, &[spend(recovery, 1), spend(strange, 4)]),
            1 => queue(3, &[spend(recovery, 1), spend(strange, 2), spend(strange, 3)]),
            _ => queue(1, &[spend(strange, 3), spend("CHOSEN", 5)]),
        })
    });
    let told = [
        format!("raised {recovery} 0: reported by 2 of 3"),
        format!("raised {recovery} 1: reported by 2 of 3"),
        format!("raised {strange} 1: reported by 1 of 3"),
        "raised GUARDIAN_UNREACHABLE_OR_STALE 2: alerts not read".into(),
        "raised EVENT_GAP 0: alerts dropped".into(),
    ];
    // Standard output closes at the last line. All other lines are written, and the file stays as it was.
    let (status, lines, errors) = run(&desk, &own, ("EVENT_GAP", ""));
    assert_eq!((status, &lines[..]), (1, &told[..4]), "{errors}");
    assert!(errors.contains("standard output does not take") && errors.contains("nobody can hear this watch"), "{errors}");
    let empty = std::fs::read_to_string(&file).unwrap();
    assert_eq!(empty.matches(r#"{"cursor": 0, "spends": []}"#).count(), 3, "{empty}");
    // The log takes what standard output does not, and that is enough.
    let log = desk.path("log");
    std::fs::write(&log, "cut").unwrap();
    let (status, _, errors) = run(&desk, &[&own[..], &["--log", &log]].concat(), ("raised", ""));
    assert_eq!((status, errors.matches("does not take").count()), (3, 1), "{errors}");
    let text = std::fs::read_to_string(&log).unwrap();
    assert_eq!(text.strip_prefix("cut\n").unwrap().lines().map(short).collect::<Vec<_>>(), told);
    // What was told is not told again. The file has hashes of it and no word of a guardian.
    let kept = std::fs::read_to_string(&file).unwrap();
    assert!(kept.contains(&desk.live.manifest.manifest_hash) && !kept.contains(&id(1)), "{kept}");
    assert_eq!(std::fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);
    assert_eq!(run(&desk, &own, ("", "")).1, told[3..4]);
    // Without the record the watch knows nothing of it, and explains nothing.
    assert_eq!(run(&desk, &["--once"], ("", "")).1[2], format!("raised {strange} 0: reported by 1 of 3"));

    // The third guardian says one spend that two report and one that is new. Its health does not matter.
    script(&desk, move |_, node, path, _| {
        Some(match (node, path) {
            (0, "/events") => queue(2, &[]),
            (1, "/events") => queue(5000, &[spend(strange, 3)]),
            (2, "/events") => queue(2, &[spend(strange, 3), spend(strange, 6)]),
            (2, "/healthz") => Some((401, String::new())),
            _ => return None,
        })
    });
    let (_, lines, _) = run(&desk, &own, ("", ""));
    assert_eq!(lines, [
        format!("raised {strange} 2: reported by 1 to 2 of 3"),
        "raised QUORUM_LOSSES_REDUCED federation: 1 lost, a signing quorum remains".into(),
        "raised GUARDIAN_UNREACHABLE_OR_STALE 2: its health was not read".into(),
        "raised EVENT_GAP 0: cursor went back".into(),
        "raised EVENT_GAP 1: alerts dropped".into(),
    ]);

    // One watch at a time, and only its own whole file.
    let refused = |more: &[&str], reason: &str| {
        let (status, lines, errors) = run(&desk, &[&own[..], more].concat(), ("", ""));
        assert!(status == 1 && lines.is_empty() && errors.contains(reason), "{reason}: {errors}");
    };
    let lock = place.lock().unwrap();
    refused(&[], "another watch holds it");
    drop(lock);
    let whole = std::fs::read_to_string(&file).unwrap();
    let put = |text: &str| std::fs::write(&file, text).unwrap();
    for damage in [&whole[..whole.len() / 2], "", &whole.replacen("\"cursor\"", "\"cursor\" ", 1), &whole.replacen('+', "++", 1)] {
        put(damage);
        refused(&[], "is damaged");
    }
    put(&whole.replace(&desk.live.manifest.manifest_hash, &id(1)));
    refused(&[], "belongs to another vault");
    put(&whole);
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o620)).unwrap();
    refused(&[], "only its owner can read");
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    // The log is none of these files, by whatever name.
    let link = desk.path("link");
    std::os::unix::fs::symlink(&file, &link).unwrap();
    for log in [&journal, &file, &format!("{file}.lock"), &format!("{file}.new"), &link] {
        refused(&["--log", log], "--log is the authorization record");
    }
    refused(&["--log", "/none/log"], "cannot be written");
    assert_eq!(std::fs::read_to_string(&file).unwrap(), whole);
    // A folder in the place of the next file: the watch does not start with a file that it cannot replace.
    std::fs::create_dir(format!("{file}.new")).unwrap();
    refused(&[], "cannot be replaced");
}

/// The local clock alone measures a burst, and a run never counts what it did not see rise.
#[test]
fn a_burst_is_a_rise_that_this_run_saw_within_its_time() {
    let desk = Desk::new(&[]);
    script(&desk, |step, node, path, _| {
        let reject = |count: u64| {
            json!({"kind": "CHANNEL_FRESHNESS_REJECT", "peer_node_id": 2, "reject_count": count, "skew_secs": -9})
        };
        (node == 0 && path == "/events").then(|| match step {
            // 50 are older than the run. Then 2 and 1 more in 2 steps. A dropped event says nothing.
            0 => queue(1, &[reject(50)]),
            1 => queue(1, &[reject(52)]),
            2 => queue(9, &[]),
            3 | 5 => queue(9, &[reject(53)]),
            // An answer that cannot be read ends nothing.
            4 => ok(json!("CHOSEN")),
            // One below the last, or none after a clean queue, starts the count again.
            6..=8 => queue(9, &[reject(10)]),
            9 => queue(0, &[]),
            _ => queue(1, &[reject(u64::MAX)]),
        })
    });
    // What is older than the run is no burst of it.
    assert_eq!(run(&desk, &["--once"], ("", "")), (0, vec![], String::new()));
    desk.clock.reset();
    let window = (4 * PAUSE).to_string();
    let (_, lines, _) = run(&desk, &["--count", "11", "--burst-secs", &window], ("", ""));
    let own: Vec<_> = lines.iter().filter(|line| line.contains("BURST")).collect();
    let line = |state: &str| format!("{state} CHANNEL_FRESHNESS_REJECT_BURST 0: burst");
    assert_eq!(own, [&line("raised"), &line("cleared"), &line("raised")], "{lines:?}");

    // The time is that of the guardian's own answer. The poll goes on for 15 seconds, because another is behind.
    script(&desk, |_, node, path, now| match (node, path) {
        (0, "/events") => {
            let count = if now == NOW { 1 } else { 4 };
            let reject = json!({"kind": "CHANNEL_FRESHNESS_REJECT", "peer_node_id": 2, "reject_count": count, "skew_secs": 9});
            Some(queue(1, &[reject]))
        }
        (1, "/healthz") if now > NOW => Some(health(now, "vault_chain_sync", chain("catching_up", None))),
        _ => None,
    });
    let args = ["watch", "--interval", "5", "--count", "2", "--burst-secs", "10"];
    let (_, out, _) = desk.run(&args, "", ("", ""));
    assert!(out.contains("CHANNEL_FRESHNESS_REJECT_BURST"), "{out}");
}

/// `OPR-87`, "The hook": what it gets, what it does not get, and what its failure is.
#[test]
fn the_hook_runs_apart_from_the_watch_and_its_failure_is_told() {
    let desk = Desk::new(&[]);
    script(&desk, |_, node, path, now| {
        (node == 1 && path == "/healthz").then(|| health(now, "locked_down", json!(true)))
    });
    let (hook, seen) = (desk.path("hook"), desk.path("seen"));
    // A file that this process was given open, as a shell gives one.
    let given = std::fs::File::create(desk.path("given")).unwrap();
    rustix::io::fcntl_setfd(&given, rustix::io::FdFlags::empty()).unwrap();
    let folders = std::env::var_os("PATH").unwrap();
    let program = |name: &str| {
        let mut paths = std::env::split_paths(&folders).map(|folder| folder.join(name));
        paths.find(|path| path.exists()).unwrap().display().to_string()
    };
    let alarm = |body: &str| {
        std::fs::write(&hook, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o700)).unwrap();
        run(&desk, &["--once", "--hook-secs", "1", "--on-alert", &hook], ("", ""))
    };
    let (own, open) = (desk.path("own"), desk.path("open"));
    let (status, lines, errors) = alarm(&format!(
        "exec >{seen}\nprintf '%s\\n' \"$# $1 $2\"\nread -r pid name state parent group session rest </proc/$$/stat\n\
         [ $group$session = $$$$ ] && echo apart\nread -r line && echo input\n\
         {} -l /proc/$$/fd/ >{open}\n{} /proc/$$/environ >{own}\nexit 0",
        program("ls"),
        program("cat")
    ));
    assert_eq!((status, lines.len(), errors.as_str()), (3, 1, ""));
    let open = std::fs::read_to_string(open).unwrap();
    assert!(open.contains("/seen") && !open.contains("/given"), "{open}");
    let seen = std::fs::read_to_string(&seen).unwrap() + &std::fs::read_to_string(own).unwrap().replace('\0', "\n");
    let mut seen: Vec<_> = seen.lines().collect();
    let line = seen[0].strip_prefix("2 LOCKED_DOWN ").unwrap();
    assert_eq!(short(line), lines[0]);
    let summary = serde_json::from_str::<Value>(line).unwrap()["summary"].as_str().unwrap().to_owned();
    assert_eq!(seen[1], "apart");
    seen.drain(..2);
    seen.sort_unstable();
    let pairs = ["CLASS=LOCKED_DOWN", &format!("JSON={line}"), &format!("SUMMARY={summary}")];
    assert_eq!(seen, pairs.map(|pair| format!("BTC_POLICY_ALERT_{pair}")));

    let failed = |lines: &[String], why: &str| {
        assert_eq!(lines[1..], [format!("hook-failed LOCKED_DOWN 1: {why}")]);
    };
    failed(&alarm("exit 3").1, "it ended with the exit status 3");
    // The whole group ends, also what the program started and left.
    let pid = desk.path("pid");
    failed(&alarm(&format!("{} 60 &\necho $! >{pid}\nwait", program("sleep"))).1, "it was killed after 1 s");
    let pid = std::fs::read_to_string(pid).unwrap();
    let ended = || std::fs::read_to_string(format!("/proc/{}/stat", pid.trim())).map_or(true, |stat| stat.contains(") Z "));
    let limit = Instant::now() + Duration::from_secs(20);
    while !ended() {
        assert!(Instant::now() < limit, "the program that the hook started still runs");
        std::thread::sleep(LOOK);
    }
    std::fs::remove_file(&hook).unwrap();
    let (status, lines, _) = run(&desk, &["--once", "--on-alert", &hook], ("", ""));
    assert!(status == 3 && lines[1].contains("it did not start"), "{lines:?}");
    // Nobody takes the line of the failure, so the watch ends.
    assert_eq!(run(&desk, &["--count", "2", "--on-alert", &hook], ("hook-failed", "")).0, 1);

    for (more, reason) in [
        (&["--on-alert", "hook"][..], "--on-alert is an absolute path"),
        (&["--once", "--count", "2"], "give either --once or --count"),
        (&["--once", "--once"], "--once is given twice"),
        (&["--interval", "0"], "--interval is at least 1"),
    ] {
        let (status, out, errors) = desk.run(&[&["watch"], more].concat(), "", ("", ""));
        assert!(status == 2 && out.is_empty() && errors.starts_with(reason), "{errors}");
    }
}
