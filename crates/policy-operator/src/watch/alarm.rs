//! What one poll means (`OPR-87`): the conditions that hold, the events that it brought, and which of them
//! are news. No text here repeats a word or a number of a guardian (`OPR-8`).

use super::memory::Kept;
use crate::poll::{Kind, Queue, Row};
use crate::record::Held;
use policy_btc::chain::SyncState;
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

/// In the order in which the lines of one poll come, and so the hooks: what cannot wait is first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Class {
    UnrequestedPending,
    RecoverySpend,
    UnrecognizedSpend,
    LockedDown,
    Quorum,
    Guardian,
    Escape,
    History,
    Gap,
    Peer,
    Burst,
}

impl Class {
    pub(super) fn name(self) -> &'static str {
        match self {
            Self::UnrequestedPending => "UNREQUESTED_PENDING_COMMITMENT",
            Self::RecoverySpend => Kind::Recovery.name(),
            Self::UnrecognizedSpend => Kind::Unrecognized.name(),
            Self::LockedDown => "LOCKED_DOWN",
            Self::Quorum => "QUORUM_LOSSES_REDUCED",
            Self::Guardian => "GUARDIAN_UNREACHABLE_OR_STALE",
            Self::Escape => "AUTOMATIC_ESCAPE_UNAVAILABLE",
            Self::History => "HISTORY_NEARLY_FULL",
            Self::Gap => "EVENT_GAP",
            Self::Peer => "PEER_DELIVERY_FAILING",
            Self::Burst => "CHANNEL_FRESHNESS_REJECT_BURST",
        }
    }
}

/// What an alarm is about, by class and key.
pub(super) type About = (Class, String);

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Alarm {
    pub(super) level: String,
    pub(super) summary: String,
}

/// What makes a condition, besides the poll.
pub(super) struct Rules {
    pub(super) stale: u64,
    pub(super) burst: u64,
    pub(super) window: Duration,
    /// How many guardians have to sign.
    pub(super) needed: usize,
}

/// What one run remembers from poll to poll. Only `kept` outlives it.
pub(super) struct Memory {
    pub(super) kept: Vec<Kept>,
    conditions: BTreeMap<About, Alarm>,
    /// The last pending list that was read from each guardian.
    lists: Vec<BTreeSet<String>>,
    /// The last reject count that a guardian gave for a peer, and when.
    counts: BTreeMap<(usize, usize), (u64, Instant)>,
    /// How far such counts rose, by guardian, and when.
    rises: Vec<(usize, u64, Instant)>,
}

/// The news of one poll, in the order of their lines.
#[derive(Default)]
pub(super) struct News {
    pub(super) raised: Vec<(About, Alarm)>,
    pub(super) cleared: Vec<(About, Alarm)>,
}

/// `OPR-82`, for every line about a spend.
const HEARSAY: &str = "This is the word of guardians, and one alone can invent it. Your own Bitcoin Core decides: \
                       look at the vault's coins there with `balance`";

impl Memory {
    pub(super) fn new(kept: Vec<Kept>) -> Self {
        Self {
            lists: vec![BTreeSet::new(); kept.len()],
            kept,
            conditions: BTreeMap::new(),
            counts: BTreeMap::new(),
            rises: Vec::new(),
        }
    }

    /// How many conditions hold.
    pub(super) fn active(&self) -> usize {
        self.conditions.len()
    }

    /// Take in one poll. `held` is the record as it stood after the last answer.
    pub(super) fn assess(&mut self, rows: &[Row], held: &Held, rules: &Rules) -> News {
        let mut news = News::default();
        let events = self.events(rows, held);
        let (mut conditions, renewed) = self.pending(rows, held);
        self.states(rows, rules, &mut conditions);
        self.bursts(rows, rules, &mut conditions);
        for (about, alarm) in &conditions {
            let before = self.conditions.get(about).map(|alarm| &alarm.level);
            if before != Some(&alarm.level) || renewed.contains(about) {
                news.raised.push((about.clone(), alarm.clone()));
            }
        }
        let before = std::mem::replace(&mut self.conditions, conditions);
        news.cleared.extend(before.into_iter().filter(|(about, _)| !self.conditions.contains_key(about)));
        news.raised.extend(events);
        news.raised.sort_by(|(one, _), (other, _)| one.cmp(other));
        news
    }

    /// Unrecorded ids. One that the last list did not have raises the condition again. A list that was not
    /// read changes nothing.
    fn pending(&mut self, rows: &[Row], held: &Held) -> (BTreeMap<About, Alarm>, BTreeSet<About>) {
        let (mut conditions, mut renewed) = (BTreeMap::new(), BTreeSet::new());
        for (node, row) in rows.iter().enumerate() {
            let about = (Class::UnrequestedPending, node.to_string());
            let Ok(list) = &row.pending else {
                self.stays(about, &mut conditions);
                continue;
            };
            let mut strangers = list.iter().filter(|id| !held.ids.contains(*id)).peekable();
            if strangers.peek().is_some() {
                if strangers.any(|id| !self.lists[node].contains(id)) {
                    renewed.insert(about.clone());
                }
                let summary = format!(
                    "guardian {node} holds a request that is not in the authorization record. If you did not send \
                     it, freeze the vault before its hold ends. It cannot tell you which coins it spends: do not \
                     guess. `pending` compares the guardians"
                );
                conditions.insert(about, alarm("not in the record", summary));
            }
            self.lists[node].clone_from(list);
        }
        (conditions, renewed)
    }

    /// Keep a condition of which this poll said nothing.
    fn stays(&self, about: About, conditions: &mut BTreeMap<About, Alarm>) {
        if let Some(alarm) = self.conditions.get(&about) {
            conditions.insert(about, alarm.clone());
        }
    }

    /// The conditions that a guardian's own report makes, and the federation's.
    fn states(&self, rows: &[Row], rules: &Rules, conditions: &mut BTreeMap<About, Alarm>) {
        for (node, row) in rows.iter().enumerate() {
            let key = node.to_string();
            let down = row.down(rules.stale).map(|why| {
                alarm(why, format!("guardian {node} counts as lost ({why}). Look at its host and its log"))
            });
            let deaf = || {
                let summary = format!(
                    "guardian {node} answers, but its alerts could not be read. This watch hears of no spend from it"
                );
                row.events.is_err().then(|| alarm("alerts not read", summary))
            };
            if let Some(alarm) = down.or_else(deaf) {
                conditions.insert((Class::Guardian, key.clone()), alarm);
            }
            let peers = (0..rows.len()).filter(|peer| *peer != node);
            let peers = peers.map(|peer| (peer, (Class::Peer, format!("{node},{peer}"))));
            let history = (Class::History, key.clone());
            let Ok(health) = &row.health else {
                self.stays(history, conditions);
                self.stays((Class::LockedDown, key.clone()), conditions);
                self.stays((Class::Escape, key), conditions);
                peers.for_each(|(_, about)| self.stays(about, conditions));
                continue;
            };
            if health.locked_down {
                let summary = format!("guardian {node} is locked down and signs only the Escape");
                conditions.insert((Class::LockedDown, key.clone()), alarm("locked down", summary));
            }
            if !health.chain_ready() {
                let level = match health.chain.as_ref().map(|sync| sync.state) {
                    None | Some(SyncState::Ready) => "not reported",
                    Some(SyncState::Stalled) => "stalled",
                    Some(SyncState::Scanning) => "scanning",
                    Some(SyncState::CatchingUp) => "catching_up",
                    Some(SyncState::NeverSynced) => "never_synced",
                };
                let summary = format!(
                    "guardian {node} could not send an Automatic Escape now (chain view: {level}). Look at its \
                     Bitcoin Core"
                );
                conditions.insert((Class::Escape, key), alarm(level, summary));
            }
            if !health.history.below_warning {
                let level = health.history.level;
                let summary = format!("guardian {node}: history is {level}");
                conditions.insert(history, alarm(level, summary));
            }
            for (peer, about) in peers.filter(|(peer, _)| health.links.get(peer) == Some(&true)) {
                let summary = format!(
                    "guardian {node} gave up a delivery to guardian {peer} and has had no reply since. Look at the \
                     link between them"
                );
                conditions.insert(about, alarm("failing", summary));
            }
        }
        let nodes = rows.len();
        let live = rows.iter().filter(|row| row.down(rules.stale).is_none()).count();
        if live < nodes {
            let (lost, needed) = (nodes - live, rules.needed);
            let (level, rest) = match live.checked_sub(needed) {
                None => ("no signing quorum", "Only Recovery moves the coins until more are back".to_owned()),
                Some(0) => ("a signing quorum remains", "One more loss ends the quorum".to_owned()),
                Some(spare) => ("a signing quorum remains", format!("The quorum can lose {spare} more")),
            };
            let summary = format!("{lost} of {nodes} guardians count as lost, and {needed} have to sign. {rest}");
            let about = (Class::Quorum, "federation".to_owned());
            conditions.insert(about, alarm(&format!("{lost} lost, {level}"), summary));
        }
    }

    /// Rejects of stale messages. The first count of a run, one after a longer pause and one below the last
    /// are where counting starts, and only a rise after it counts. All times of a guardian are those of its own
    /// answers. The rises that are recorded make the condition, also when this poll read nothing.
    fn bursts(&mut self, rows: &[Row], rules: &Rules, conditions: &mut BTreeMap<About, Alarm>) {
        for (node, row) in rows.iter().enumerate() {
            let now = row.heard;
            let recent = |at: &Instant| now.saturating_duration_since(*at) <= rules.window;
            self.rises.retain(|(of, _, at)| *of != node || recent(at));
            for peer in 0..rows.len() {
                let Ok(queue) = &row.events else { break };
                // A queue that dropped something may have dropped the reject that it does not name.
                let none = (queue.cursor == queue.held).then_some(0);
                let Some(count) = queue.rejects.get(&peer).copied().or(none) else {
                    continue;
                };
                let before = self.counts.insert((node, peer), (count, now));
                if let Some((before, _)) = before.filter(|(before, at)| recent(at) && *before < count) {
                    self.rises.push((node, count - before, now));
                }
            }
            let rises = self.rises.iter().filter(|(of, _, _)| *of == node);
            if rises.fold(0u64, |sum, (_, rise, _)| sum.saturating_add(*rise)) >= rules.burst {
                let summary = format!(
                    "guardian {node} refused at least {} stale channel messages within {} s. Look at the clocks of \
                     the guardians and at their links",
                    rules.burst,
                    rules.window.as_secs()
                );
                conditions.insert((Class::Burst, node.to_string()), alarm("burst", summary));
            }
        }
    }

    /// Consume what the queues brought, whatever the health of their guardians. One line for each guardian
    /// and class.
    fn events(&mut self, rows: &[Row], held: &Held) -> Vec<(About, Alarm)> {
        let queues: Vec<(usize, &Queue)> =
            rows.iter().enumerate().filter_map(|(node, row)| Some((node, row.events.as_ref().ok()?))).collect();
        let fresh: Vec<_> = queues.iter().map(|(node, queue)| (*node, self.kept[*node].consume(queue))).collect();
        let nodes = rows.len();
        let reporting = |mark| self.kept.iter().filter(|kept| kept.listed.contains(mark)).count();
        let mut news = Vec::new();
        for (node, fresh) in &fresh {
            for (kind, class, what) in [
                (Kind::Recovery, Class::RecoverySpend, "by the recovery branch, which takes two recovery keys"),
                (Kind::Unrecognized, Class::UnrecognizedSpend, "in a transaction that it did not accept"),
            ] {
                // The record explains no spend of the recovery branch (`WTC-17`).
                let explained = |txid| kind == Kind::Unrecognized && held.txids.contains(txid);
                let spends = fresh.spends.iter().filter(|(spend, _)| spend.kind == kind && !explained(&spend.txid));
                let counts: BTreeSet<_> = spends.map(|(_, mark)| reporting(mark)).collect();
                let (Some(least), Some(most)) = (counts.first(), counts.last()) else {
                    continue;
                };
                let level = match least == most {
                    true => format!("reported by {most} of {nodes}"),
                    false => format!("reported by {least} to {most} of {nodes}"),
                };
                let summary = format!("guardian {node} reports that a coin left the vault {what}. {HEARSAY}");
                news.push(((class, node.to_string()), alarm(&level, summary)));
            }
            if let Some(gap) = fresh.gap {
                let summary = format!(
                    "guardian {node} lost alerts that this watch had not read, and a spend can be one of them. Look \
                     at the vault's coins with `balance`"
                );
                news.push(((Class::Gap, node.to_string()), alarm(gap, summary)));
            }
        }
        news
    }
}

fn alarm(level: &str, summary: String) -> Alarm {
    Alarm {
        level: level.into(),
        summary,
    }
}
