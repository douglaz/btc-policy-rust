//! The offer of one request to the guardians and the watch after it (`OPR-48`, `OPR-49`, `OPR-51`).
//! Once an attempt may have delivered the request, nothing here can say that it did not.

use crate::guardian::{Exchange, Reply};
use policy_fed::rev5::wire::{answer, Answer};
use std::collections::BTreeMap;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// The most time of one attempt, and the time between two looks of the watch.
pub(crate) const MINUTE: Duration = Duration::from_secs(60);

/// `OPR-51`, word for word.
pub(crate) const WARNING: &str = "delivery may already have happened; terminating ingress/watch is NOT \
proof the transaction did not/will not broadcast; the change may already be spent; NEVER reissue without \
an independent chain check.";

/// `OPR-51`, word for word.
pub(crate) const NO_DELIVERY: &str = "DEFINITE NO DELIVERY: no /sign request byte was written; the \
earlier pre-ingress warning does not apply to this batch";

/// The two clocks of a command that submits, so that a test can hold them.
pub trait Clock {
    /// Seconds since 1970. A clock before that makes every request look expired, which refuses it.
    fn wall(&self) -> u64 {
        let time = SystemTime::now().duration_since(UNIX_EPOCH);
        time.map_or(u64::MAX, |time| time.as_secs())
    }

    fn now(&self) -> Instant;
    fn sleep(&self, time: Duration);
}

pub struct Monotonic;

impl Clock for Monotonic {
    fn now(&self) -> Instant {
        Instant::now()
    }

    fn sleep(&self, time: Duration) {
        std::thread::sleep(time);
    }
}

/// What one attempt was. No text and no number of the peer is in it (`OPR-8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Attempt {
    /// The time of the offer was over. No connection was tried.
    NoTime,
    /// No connection, so no byte of the request was written.
    NoConnection,
    /// The request may have arrived, and no usable answer came.
    NoAnswer,
    /// An HTTP status that a guardian gives, other than 200.
    Status(u16),
    Refused(&'static str),
    /// An acceptance of something else.
    OtherCommitment,
    Accepted,
}

impl std::fmt::Display for Attempt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoTime => f.write_str("not asked, because no time was left"),
            Self::NoConnection => f.write_str("no connection, and nothing of the request was sent"),
            Self::NoAnswer => f.write_str("no usable answer. The request may have been delivered"),
            Self::Status(status) => write!(f, "HTTP status {status}"),
            Self::Refused(code) => write!(f, "refusal {code}: {}", explain(code)),
            Self::OtherCommitment => f.write_str("an acceptance that names another commitment"),
            Self::Accepted => f.write_str("accepted"),
        }
    }
}

/// This program's own words for a code. They promise no remedy (`OPR-9`).
fn explain(code: &str) -> &'static str {
    match code {
        "WRONG_DESCRIPTOR" => "it says that a coin belongs to another vault",
        "UNKNOWN_INPUT" => "it says that it does not know a coin",
        "DEST_NOT_ALLOWED" => "it says that a payment goes to no sealed destination",
        "CHANGE_NOT_DERIVABLE" => "it says that the change is not the vault's",
        "FEE_EXCEEDS_CAP" => "it says that a fee is above the sealed limit",
        "BAD_SIGHASH" => "it says that a signature does not cover the whole transaction",
        "USER_SIG_INVALID" => "it says that a user signature does not verify",
        "COMMITMENT_EXPIRED" => "it says that the request has expired at its own clock",
        "EXPIRY_TOO_SHORT" => "it says that too little time is left for its own settings",
        "PSBT_INCONSISTENT" => "it says that the request does not agree with itself or with its chain view",
        "BAD_PIN" => "it did not take the PIN",
        "FRAUD_SUSPECTED" => "it says that it is locked down",
        "COORD_AUTH_INVALID" => "it says that the coordinator's signature does not verify",
        "NONCE_REPLAYED" => "it says that it saw this request before",
        "COORD_NONCE_CAPACITY" | "CANDIDATE_CAPACITY" | "HISTORY_CAPACITY" => {
            "it says that it has no room for another request"
        }
        "REFRESH_TOO_SOON" => "it says that a coin is too young for a refresh",
        "REFRESH_FEE_EXCEEDS_CAP" => "it says that the fee is above the sealed limit of a refresh",
        "REFRESH_SUBORDINATED" => "it says that a payment of these coins goes first",
        "HOT_BUDGET_EXCEEDED" => "it says that the payment is above the sealed limit of one spend",
        "HOT_VELOCITY_EXCEEDED" => "it says that the payment is above what its spend window has left",
        _ => "it did not take the request",
    }
}

/// What a reply is to a program that expects `id`. Everything else in it stays there.
fn judge(id: &str, reply: &Reply) -> Attempt {
    match reply.read() {
        (Some(200), body) => match body.and_then(answer) {
            Some(Answer::Accepted(given)) if given == id => Attempt::Accepted,
            Some(Answer::Accepted(_)) => Attempt::OtherCommitment,
            Some(Answer::Refused(code)) => Attempt::Refused(code),
            None => Attempt::NoAnswer,
        },
        (Some(status), _) if [400, 401, 404, 405, 408, 413, 429, 500].contains(&status) => {
            Attempt::Status(status)
        }
        _ => Attempt::NoAnswer,
    }
}

/// What the offer of one request came to.
#[derive(Default)]
pub(crate) struct Delivery {
    pub(crate) accepted: Option<usize>,
    /// Each attempt with the guardian that it went to.
    pub(crate) attempts: Vec<(usize, Attempt)>,
    /// The sticky state of `OPR-49`: an attempt may have delivered the request.
    pub(crate) possible: bool,
}

impl Delivery {
    /// Every answer was a refusal by a guardian that read the request.
    pub(crate) fn refused(&self) -> bool {
        self.attempts.iter().all(|(_, attempt)| matches!(attempt, Attempt::Refused(_)))
    }

    /// One line for each kind of outcome, with the guardians that gave it.
    pub(crate) fn report(&self) -> String {
        let mut kinds: BTreeMap<Attempt, Vec<usize>> = BTreeMap::new();
        for (node, attempt) in &self.attempts {
            let nodes = kinds.entry(*attempt).or_default();
            if !nodes.contains(node) {
                nodes.push(*node);
            }
        }
        let lines = kinds.into_iter().map(|(attempt, nodes)| {
            let nodes: Vec<_> = nodes.iter().map(usize::to_string).collect();
            format!("node {}: {attempt}\n", nodes.join(", "))
        });
        lines.collect()
    }
}

/// Offer one request to the guardians in turn, from `first` on, until one accepts the commitment `id`.
/// `endpoints` is the number of endpoints of each. `send` gives the same bytes to one endpoint, by an
/// absolute time.
pub(crate) fn offer(
    endpoints: &[usize],
    first: usize,
    id: &str,
    deadline: Instant,
    clock: &dyn Clock,
    send: &mut dyn FnMut(usize, usize, Instant) -> Exchange,
) -> Delivery {
    let mut delivery = Delivery::default();
    let nodes = (first..endpoints.len()).chain(0..first);
    'nodes: for node in nodes {
        for endpoint in 0..endpoints[node] {
            let now = clock.now();
            let exchange = (now < deadline).then(|| {
                let end = now.checked_add(MINUTE).map_or(deadline, |end| end.min(deadline));
                send(node, endpoint, end)
            });
            let before = delivery.possible;
            // The state moves before a byte of the reply is read, and it never moves back.
            delivery.possible |= matches!(exchange, Some(Exchange::Sent(_)));
            let attempt = match &exchange {
                None => Attempt::NoTime,
                Some(Exchange::NotSent) => Attempt::NoConnection,
                Some(Exchange::Sent(reply)) => judge(id, reply),
            };
            delivery.attempts.push((node, attempt));
            match attempt {
                Attempt::Accepted => {
                    delivery.accepted = Some(node);
                    break 'nodes;
                }
                // Only after an earlier attempt can the guardian have had this request from here.
                Attempt::Refused("NONCE_REPLAYED") if before => break 'nodes,
                // Another endpoint reaches the same guardian, which would call it a replay.
                Attempt::Refused(_) => continue 'nodes,
                _ => {}
            }
        }
    }
    delivery
}

/// What one look at the watched output gave.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Look {
    There,
    /// Bitcoin Core does not show the output, or shows another one.
    Absent,
    Failed,
}

/// Look once a minute until the exact output is there, and one last time at `deadline` or after it.
/// Nothing else ends the watch. `tell` hears of each change.
pub(crate) fn watch(
    deadline: Instant,
    clock: &dyn Clock,
    look: &mut dyn FnMut() -> Look,
    tell: &mut dyn FnMut(Look),
) -> bool {
    let mut told = None;
    loop {
        let started = clock.now();
        let seen = look();
        if seen == Look::There {
            return true;
        }
        if started >= deadline {
            return false;
        }
        if told != Some(seen) {
            tell(seen);
            told = Some(seen);
        }
        let next = started.checked_add(MINUTE).map_or(deadline, |next| next.min(deadline));
        clock.sleep(next.saturating_duration_since(clock.now()));
    }
}

#[cfg(test)]
pub(crate) mod tests;
