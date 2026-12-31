use super::*;
use crate::copies::copies;
use std::cell::RefCell;
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

const ID: &str = "abab";

/// A clock that only sleeps and attempts move. A clone goes with it.
#[derive(Clone)]
pub(crate) struct Held(Instant, Arc<Mutex<Duration>>);

impl Held {
    pub(crate) fn new() -> Self {
        Self(Instant::now(), Arc::default())
    }

    /// Back to its start.
    pub(crate) fn reset(&self) {
        *self.1.lock().unwrap() = Duration::ZERO;
    }

    fn after(&self, secs: u64) -> Instant {
        self.0 + Duration::from_secs(secs)
    }
}

impl Clock for Held {
    fn wall(&self) -> u64 {
        1_800_000_000 + self.1.lock().unwrap().as_secs()
    }

    fn now(&self) -> Instant {
        self.0 + *self.1.lock().unwrap()
    }

    fn sleep(&self, time: Duration) {
        *self.1.lock().unwrap() += time;
    }
}

fn accepted(id: &str) -> Exchange {
    Exchange::Sent(Reply::of(200, &format!(r#"{{"accepted":{{"commitment_id":"{id}"}}}}"#)))
}

fn refused(code: &str) -> Exchange {
    let body = format!(r#"{{"refusal":{{"code":"{code}","check":"CHOSEN","detail":"CHOSEN"}}}}"#);
    Exchange::Sent(Reply::of(200, &body))
}

/// Offer to guardians with two endpoints each. `N` is no connection, `L` a lost answer, `R` a replay,
/// `P` another refusal, `4` a status of 400, `M` an acceptance of something else and `A` an acceptance.
/// Returns which endpoints were asked and what the offer came to.
fn run(first: usize, script: &str) -> (String, Delivery) {
    let mut answers = script.chars();
    let mut asked = String::new();
    let clock = Held::new();
    let delivery = offer(&[2, 2, 2], first, ID, clock.after(600), &clock, &mut |node, endpoint, _| {
        asked += &format!("{node}{} ", ['a', 'b'][endpoint]);
        match answers.next().unwrap() {
            'N' => Exchange::NotSent,
            'L' => Exchange::Sent(Reply::of(200, "CHOSEN")),
            'R' => refused("NONCE_REPLAYED"),
            'P' => refused("BAD_PIN"),
            '4' => Exchange::Sent(Reply::of(400, "CHOSEN")),
            'M' => accepted("CHOSEN"),
            _ => accepted(ID),
        }
    });
    assert_eq!(answers.next(), None, "{script}: the offer ended early after {asked}");
    assert!(!delivery.report().contains("CHOSEN"));
    (asked.trim_end().into(), delivery)
}

#[test]
fn an_offer_goes_on_until_a_guardian_has_this_request() {
    for (first, script, asked, accepted, possible) in [
        (0, "A", "0a", Some(0), true),
        (2, "NNA", "2a 2b 0a", Some(0), true),
        // A replay on a first attempt is somebody else's. Later it can be this request.
        (0, "RA", "0a 1a", Some(1), true),
        (0, "NNRA", "0a 0b 1a 2a", Some(2), true),
        (0, "4R", "0a 0b", None, true),
        (0, "LNR", "0a 0b 1a", None, true),
        (0, "PR", "0a 1a", None, true),
        (0, "RR", "0a 1a", None, true),
        // A refusal is the guardian's, whichever endpoint gave it. A lost answer is one endpoint's.
        (1, "PLLP", "1a 2a 2b 0a", None, true),
        (0, "4MA", "0a 0b 1a", Some(1), true),
        (0, "MNNNNN", "0a 0b 1a 1b 2a 2b", None, true),
        (0, "NNNNNN", "0a 0b 1a 1b 2a 2b", None, false),
    ] {
        let (given, delivery) = run(first, script);
        assert_eq!((given.as_str(), delivery.accepted), (asked, accepted), "{script}");
        assert_eq!(delivery.possible, possible, "{script}");
    }
    assert!(run(0, "PPP").1.refused());
    assert!(!run(0, "PLLP").1.refused() && !run(0, "NNPP").1.refused());
    let report = run(0, "PLLP").1.report();
    let lines: Vec<_> = report.lines().collect();
    assert_eq!(lines[0], "node 1: no usable answer. The request may have been delivered");
    assert_eq!(lines[1], "node 0, 2: refusal BAD_PIN: it did not take the PIN");
}

/// `API-16`: one absolute end for the offer, and at most a minute for each endpoint.
#[test]
fn a_slow_endpoint_takes_the_time_of_the_later_ones() {
    let clock = Held::new();
    let ends = RefCell::new(Vec::new());
    let deadline = clock.after(130);
    let delivery = offer(&[1, 1, 1, 1], 0, ID, deadline, &clock, &mut |_, _, end| {
        ends.borrow_mut().push(end);
        clock.sleep(end - clock.now());
        Exchange::NotSent
    });
    assert_eq!(*ends.borrow(), [clock.after(60), clock.after(120), deadline]);
    assert_eq!(delivery.attempts[3], (3, Attempt::NoTime));
    assert!(!delivery.possible);
}

#[test]
fn a_watch_looks_each_minute_and_once_at_the_end() {
    let see = |script: &[Look], takes: u64| {
        let (clock, mut looks) = (Held::new(), Vec::new());
        let mut script = script.iter();
        let mut told = 0;
        let deadline = clock.after(130);
        let mut look = || {
            looks.push((clock.now() - clock.0).as_secs());
            clock.sleep(Duration::from_secs(takes));
            *script.next().unwrap()
        };
        let seen = watch(deadline, &clock, &mut look, &mut |_| told += 1);
        (seen, looks, told)
    };
    use Look::{Absent, Failed, There};
    assert_eq!(see(&[There], 0), (true, vec![0], 0));
    // Nothing but the output ends it, and it says only what is new.
    let looks = vec![0, 60, 120, 130];
    assert_eq!(see(&[Failed, Absent, Absent, There], 0), (true, looks.clone(), 2));
    assert_eq!(see(&[Absent, Absent, Failed, Failed], 0), (false, looks, 2));
    // A slow look is not made up for, and one that began before the end is not the last.
    assert_eq!(see(&[Absent, Absent, Absent], 70), (false, vec![0, 70, 140], 1));
}

/// A guardian that holds the PIN can write it into any place of its reply (`OPR-8`).
#[test]
fn an_echo_in_a_reply_is_copied_nowhere() {
    let echo = hex::encode(policy_crypto::rev5::random::<32>().unwrap());
    // The echo is in the middle, because what frees a copy can write over both of its ends.
    let text = Zeroizing::new(format!("{0}{echo}{0}", "x".repeat(2_000)));
    let forms = [
        r#"{"refusal":{"code":"ECHO"}}"#,
        r#"{"refusal":{"code":"\u0031ECHO"}}"#,
        r#"{"accepted":{"commitment_id":"\u0031ECHO"}}"#,
        r#"{"accepted":{"\u0031ECHO":"x"}}"#,
        r#"{"\u0031ECHO":{}}"#,
        r#"{"refusal":"ECHO"}"#,
        r#"{"refusal":{"code":["ECHO"]}}"#,
        r#"{"accepted":{"commitment_id":"x","commitment_id":"ECHO"}}"#,
        r#""ECHO""#,
        r#"{"refusal":{"code":"\u0031ECHO"#,
    ];
    let replies = forms.map(|form| Zeroizing::new(form.replace("ECHO", &text).into_bytes()));
    let own = copies(echo.as_bytes());
    // A thread frees into a heap of its own, which the scan does not write over.
    std::thread::scope(|scope| {
        for reply in &replies {
            scope.spawn(|| assert_eq!(answer(reply), None));
        }
    });
    assert!(copies(echo.as_bytes()).iter().all(|copy| own.contains(copy)));
}
