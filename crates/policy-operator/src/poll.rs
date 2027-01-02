//! One poll of every guardian (`OPR-52`): what `/healthz`, `/pending` and `/events` said, checked against
//! `API-17` to `API-21`. A guardian that is silent, slow or wrong costs its own row alone, and no text that
//! it chose leaves this module except in a commitment id or a transaction id, which the callers compare.

use crate::delivery::Clock;
use crate::guardian::{Bearer, Call, Exchange, Guardians, STATUSES};
use crate::recover::{Args, Stop};
use crate::submit::Live;
use policy_btc::chain::SyncState;
use policy_btc::secret::read_secret;
use policy_fed::rev5::VaultChainSync;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

/// The most time that one endpoint has for one answer.
pub(crate) const LIMIT: Duration = Duration::from_secs(10);
/// The time after the first repeated read of a poll in which another one can begin.
const AGAIN: Duration = Duration::from_secs(15);
/// The most bytes of one answer. A full queue of alerts has less than half of them.
const ANSWER: usize = 1 << 20;
/// The most events of a queue (`WTC-20`).
pub(crate) const QUEUE: usize = 1024;
/// The most bytes of a file of read credentials.
const BEARERS: usize = 8 << 10;

/// Why an answer is not there. No text and no number of the peer is in it (`OPR-8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Unread {
    Unreachable,
    /// A status that a guardian gives.
    Status(u16),
    OtherStatus,
    /// An answer that `07-node-api.md` does not admit.
    Unreadable,
}

impl std::fmt::Display for Unread {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unreachable => f.write_str("no answer"),
            Self::Status(status) => write!(f, "HTTP status {status}"),
            Self::OtherStatus => f.write_str("an HTTP status that no guardian gives"),
            Self::Unreadable => f.write_str("not a guardian's answer"),
        }
    }
}

pub(crate) struct Health {
    pub(crate) serving: bool,
    pub(crate) locked_down: bool,
    pub(crate) tick: Option<u64>,
    pub(crate) wallet: bool,
    /// Nothing for a report that is absent or that `API-19` does not admit.
    pub(crate) chain: Option<VaultChainSync>,
    pub(crate) history: HistoryUsed,
    /// Whether the link to each other guardian fails. A loopback vault has no such report.
    pub(crate) links: BTreeMap<usize, bool>,
}

impl Health {
    pub(crate) fn chain_ready(&self) -> bool {
        self.chain.as_ref().is_some_and(|sync| sync.automatic_escape_chain_ready)
    }
}

/// The closed report and whether it counts as room for the successor warning.
pub(crate) struct HistoryUsed {
    pub(crate) level: &'static str,
    pub(crate) below_warning: bool,
    pub(crate) nearly_full: bool,
}

impl HistoryUsed {
    fn read(value: Option<&Value>) -> Self {
        let (level, below_warning, nearly_full) = match value.and_then(Value::as_u64) {
            Some(0) => ("less than 50 percent", true, false),
            Some(50) => ("50 percent or more", true, false),
            Some(80) => ("80 percent or more", false, true),
            Some(95) => ("95 percent or more", false, true),
            _ => ("not reported", false, false),
        };
        Self { level, below_warning, nearly_full }
    }
}

/// The two kinds of `API-18` that name a spend.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Kind {
    Recovery,
    Unrecognized,
}

impl Kind {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Recovery => "RECOVERY_PATH_SPEND",
            Self::Unrecognized => "UNRECOGNIZED_SPEND",
        }
    }
}

pub(crate) struct Spend {
    pub(crate) kind: Kind,
    pub(crate) txid: String,
    pub(crate) outpoint: String,
}

/// One readable answer of `/events?since=0`.
pub(crate) struct Queue {
    pub(crate) cursor: u64,
    /// How many events came with the cursor.
    pub(crate) held: u64,
    pub(crate) spends: Vec<Spend>,
    /// The highest reject count of each guardian that the answer names.
    pub(crate) rejects: BTreeMap<usize, u64>,
}

/// What one guardian said.
pub(crate) struct Row {
    /// The wall clock when the last read of `/healthz` began. The rest of a poll does not age a heartbeat.
    pub(crate) asked: u64,
    pub(crate) health: Result<Health, Unread>,
    /// Each id once and in order: how often and where a guardian puts one is its own choice.
    pub(crate) pending: Result<BTreeSet<String>, Unread>,
    pub(crate) events: Result<Queue, Unread>,
    /// When the read of `events` ended, on the clock that is never set back.
    pub(crate) heard: Instant,
}

impl Row {
    /// Seconds since the heartbeat. One that is later than the read has the age 0.
    pub(crate) fn age(&self) -> Option<u64> {
        let tick = self.health.as_ref().ok()?.tick?;
        Some(self.asked.saturating_sub(tick))
    }

    /// Why this guardian does not count as live, if it does not.
    pub(crate) fn down(&self, stale: u64) -> Option<&'static str> {
        let health = match &self.health {
            Err(Unread::Unreachable) => return Some("no answer"),
            Err(_) => return Some("its health was not read"),
            Ok(health) => health,
        };
        match (&self.pending, self.age()) {
            _ if !health.serving => Some("not serving"),
            (Err(Unread::Status(500)), _) => Some("poisoned"),
            (_, None) => Some("no heartbeat"),
            (_, Some(age)) if age > stale => Some("old heartbeat"),
            (Err(_), _) => Some("its pending list was not read"),
            _ => None,
        }
    }

    fn waits_for_chain(&self) -> bool {
        !matches!(&self.health, Ok(health) if health.chain_ready())
    }
}

/// The arguments of every command that polls.
pub(crate) const READS: [&str; 4] = ["--sealed", "--key", "--bearers", "--journal"];

/// The guardians of one vault, with what a read of them needs.
pub(crate) struct Poller<'a> {
    pub(crate) live: Live,
    guardians: Guardians,
    clock: &'a dyn Clock,
}

impl<'a> Poller<'a> {
    pub(crate) fn open(args: &Args<'_>, clock: &'a dyn Clock) -> Result<Self, Stop> {
        let live = Live::read(Path::new(args.need("--sealed")?))?;
        let (key, bearers) = (args.path("--key"), args.path("--bearers"));
        if !live.checked.loopback && key.is_none() && bearers.is_none() {
            return Err("the guardians of this vault are on a network. Give --key or --bearers".into());
        }
        let key = key.map(|path| live.credential(&path)).transpose()?;
        let bearers = bearers.map(|path| read_bearers(&path, live.manifest.nodes.len())).transpose()?;
        let guardians =
            Guardians::new(&live.manifest, &live.checked, key.as_ref(), bearers.unwrap_or_default())?;
        Ok(Self {
            live,
            guardians,
            clock,
        })
    }

    pub(crate) fn nodes(&self) -> usize {
        self.live.manifest.nodes.len()
    }

    /// Read every guardian, and then again those whose chain view is not at the tip. The last read of
    /// `/healthz` decides, whatever it gives.
    pub(crate) fn poll(&self) -> Vec<Row> {
        let mut rows = self.each(|node| self.first(node));
        let last = self.clock.now() + AGAIN;
        std::thread::scope(|scope| {
            for (node, row) in rows.iter_mut().enumerate() {
                if row.health.is_ok() && row.waits_for_chain() {
                    scope.spawn(move || self.again(node, row, last));
                }
            }
        });
        rows
    }

    /// The pending list of every guardian.
    pub(crate) fn pending(&self) -> Vec<Result<BTreeSet<String>, Unread>> {
        self.each(|node| self.ids(node))
    }

    fn each<T: Send>(&self, read: impl Fn(usize) -> T + Sync) -> Vec<T> {
        std::thread::scope(|scope| {
            let read = &read;
            let reads: Vec<_> = (0..self.nodes()).map(|node| scope.spawn(move || read(node))).collect();
            reads.into_iter().map(|read| read.join().expect("a read ends")).collect()
        })
    }

    fn first(&self, node: usize) -> Row {
        // Side by side: one lost connection hides nothing else, and a dead guardian costs the time of one read.
        std::thread::scope(|scope| {
            let pending = scope.spawn(|| self.ids(node));
            let events = scope.spawn(|| (self.events(node), self.clock.now()));
            let asked = self.clock.wall();
            let health = self.health(node);
            let (events, heard) = events.join().expect("a read ends");
            Row {
                asked,
                health,
                pending: pending.join().expect("a read ends"),
                events,
                heard,
            }
        })
    }

    fn again(&self, node: usize, row: &mut Row, last: Instant) {
        while row.waits_for_chain() {
            let started = self.clock.now();
            if started > last {
                break;
            }
            row.asked = self.clock.wall();
            row.health = self.health(node);
            if row.waits_for_chain() {
                let next = started + Duration::from_secs(1);
                self.clock.sleep(next.saturating_duration_since(self.clock.now()));
            }
        }
    }

    fn health(&self, node: usize) -> Result<Health, Unread> {
        let peers = (0..self.nodes()).filter(|peer| *peer != node && !self.live.checked.loopback);
        read_health(&self.get(node, "GET /healthz")?, &peers.collect::<Vec<_>>()).ok_or(Unread::Unreadable)
    }

    fn ids(&self, node: usize) -> Result<BTreeSet<String>, Unread> {
        read_ids(&self.get(node, "GET /pending")?).ok_or(Unread::Unreadable)
    }

    fn events(&self, node: usize) -> Result<Queue, Unread> {
        read_queue(&self.get(node, "GET /events?since=0")?, self.nodes()).ok_or(Unread::Unreadable)
    }

    /// One surface from the first endpoint that gives a whole answer. A guardian answers one read of its pending list
    /// at a time and turns away another with 429 (`API-22`). That endpoint is asked again, one second after the last
    /// time, for as long as the time of one endpoint lasts.
    fn get(&self, node: usize, line: &str) -> Result<Value, Unread> {
        let call = Call {
            line,
            body: &[],
            cap: ANSWER,
        };
        let mut found = Unread::Unreachable;
        let (mut endpoint, mut last) = (0, self.clock.now() + LIMIT);
        while endpoint < self.guardians.endpoints()[node] {
            let started = self.clock.now();
            // The sockets go by the machine's own clock.
            let deadline = Instant::now() + last.saturating_duration_since(started);
            let exchange = self.guardians.exchange(node, endpoint, &call, deadline);
            let next = started + Duration::from_secs(1);
            let answer = match &exchange {
                Exchange::Sent(reply) => reply.read(),
                Exchange::NotSent => (None, None),
            };
            match answer {
                (Some(429), _) if next.max(self.clock.now()) < last => {
                    self.clock.sleep(next.saturating_duration_since(self.clock.now()));
                    continue;
                }
                (None, _) => {}
                (Some(200), body) => match body.and_then(|body| serde_json::from_slice(body).ok()) {
                    Some(value) => return Ok(value),
                    None => found = Unread::Unreadable,
                },
                (Some(status), _) if STATUSES.contains(&status) => return Err(Unread::Status(status)),
                _ => return Err(Unread::OtherStatus),
            }
            (endpoint, last) = (endpoint + 1, self.clock.now() + LIMIT);
        }
        Err(found)
    }
}

/// The read credentials of a file with one line for each guardian: its index, a space and the 64
/// hexadecimal digits of its `bearer_hex` (`MAN-46`).
fn read_bearers(path: &Path, nodes: usize) -> Result<Vec<Option<Bearer>>, String> {
    let text = read_secret("the file of read credentials", path, BEARERS).map_err(|error| error.to_string())?;
    let mut bearers = vec![None; nodes];
    for line in text.split(|byte| *byte == b'\n').filter(|line| !line.is_empty()) {
        // What is wrong with a line is told without the line.
        let wrong = || {
            format!(
                "the file of read credentials {}: each line is the index of a guardian, a space and 64 \
                 lowercase hexadecimal digits, and each guardian has one line at most",
                path.display()
            )
        };
        let space = line.iter().position(|byte| *byte == b' ').ok_or_else(wrong)?;
        let (index, digits) = (&line[..space], &line[space + 1..]);
        let index = (0..nodes).find(|node| node.to_string().as_bytes() == index).ok_or_else(wrong)?;
        let hexadecimal = digits.iter().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'));
        if digits.len() != 64 || !hexadecimal || bearers[index].is_some() {
            return Err(wrong());
        }
        bearers[index] = Some(Zeroizing::new(digits.to_vec()));
    }
    Ok(bearers)
}

/// On a network the answer has one row for each of `peers`, in this order. A link without a row would pass for
/// one that works, so an answer without one is not read at all.
pub(crate) fn read_health(answer: &Value, peers: &[usize]) -> Option<Health> {
    let flag = |name: &str| answer.get(name)?.as_bool();
    policy_btc::rev5::hex_bytes::<32>(answer.get("setup_attempt")?.as_str()?).ok()?;
    let mut links = BTreeMap::new();
    if !peers.is_empty() {
        let rows = answer.get("peers")?.as_array().filter(|rows| rows.len() == peers.len())?;
        for (row, peer) in rows.iter().zip(peers) {
            row.get("member")?.as_u64().filter(|member| *member == *peer as u64)?;
            let since = row.get("failing_since")?;
            let failing = !since.is_null();
            if failing {
                since.as_u64()?;
            }
            row.get("ok")?.as_bool().filter(|ok| *ok != failing)?;
            links.insert(*peer, failing);
        }
    }
    Some(Health {
        serving: flag("serving")?,
        locked_down: flag("locked_down")?,
        tick: match answer.get("last_deadline_tick")? {
            Value::Null => None,
            tick => Some(tick.as_u64()?),
        },
        wallet: flag("vault_wallet_serving")?,
        chain: answer.get("vault_chain_sync").and_then(read_chain),
        history: HistoryUsed::read(answer.get("history_used")),
        links,
    })
}

/// A report as `API-19` defines it: `ready` and its flag go together, and only a scan has a percentage.
fn read_chain(sync: &Value) -> Option<VaultChainSync> {
    let state = serde_json::from_value(sync.get("state")?.clone()).ok()?;
    let percent = match sync.get("percent")? {
        Value::Null => None,
        percent => Some(percent.as_u64().filter(|percent| *percent <= 100)? as u8),
    };
    let ready = sync.get("automatic_escape_chain_ready")?.as_bool()?;
    let scans = matches!(state, SyncState::Scanning | SyncState::Stalled);
    let admitted = ready == (state == SyncState::Ready) && (percent.is_none() || scans);
    admitted.then_some(VaultChainSync {
        state,
        percent,
        automatic_escape_chain_ready: ready,
    })
}

/// 32 bytes in lowercase hexadecimal digits.
fn hash(value: &Value) -> Option<&str> {
    value.as_str().filter(|text| text.len() == 64 && lowercase_hex(text))
}

pub(crate) fn lowercase_hex(text: &str) -> bool {
    text.len() % 2 == 0 && text.bytes().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn read_ids(answer: &Value) -> Option<BTreeSet<String>> {
    let ids = answer.get("pending")?.as_array()?;
    ids.iter().map(|id| hash(id).map(str::to_owned)).collect()
}

/// A part of a queue would pass for the whole of it, so one event that is not admitted makes the answer
/// unreadable.
fn read_queue(answer: &Value, nodes: usize) -> Option<Queue> {
    let alerts = answer.get("alerts")?.as_array()?;
    let mut queue = Queue {
        cursor: answer.get("cursor")?.as_u64()?,
        held: alerts.len() as u64,
        spends: Vec::new(),
        rejects: BTreeMap::new(),
    };
    if alerts.len() > QUEUE || queue.held > queue.cursor {
        return None;
    }
    for alert in alerts {
        let kind = match alert.get("kind")?.as_str()? {
            "CHANNEL_FRESHNESS_REJECT" => {
                let peer = usize::try_from(alert.get("peer_node_id")?.as_u64()?).ok()?;
                let count = alert.get("reject_count")?.as_u64()?;
                if peer >= nodes || !alert.get("skew_secs")?.is_number() {
                    return None;
                }
                let highest = queue.rejects.entry(peer).or_default();
                *highest = count.max(*highest);
                continue;
            }
            "RECOVERY_PATH_SPEND" => Kind::Recovery,
            "UNRECOGNIZED_SPEND" => Kind::Unrecognized,
            _ => return None,
        };
        let outpoint = alert.get("outpoint")?.as_str()?;
        let (txid, vout) = outpoint.split_once(':')?;
        let index: u32 = vout.parse().ok()?;
        if txid.len() != 64 || !lowercase_hex(txid) || index.to_string() != vout {
            return None;
        }
        alert.get("script")?.as_str().filter(|script| lowercase_hex(script))?;
        queue.spends.push(Spend {
            kind,
            txid: hash(alert.get("spend_txid")?)?.into(),
            outpoint: outpoint.into(),
        });
    }
    Some(queue)
}

/// The record of a command that polls. It is read once before the first guardian, so that a wrong path
/// is refused then, and again after the last answer (`OPR-53`).
pub(crate) fn journal(args: &Args<'_>) -> Result<Option<PathBuf>, Stop> {
    let journal = args.path("--journal");
    journal.as_deref().map(crate::record::read).transpose()?;
    Ok(journal)
}
