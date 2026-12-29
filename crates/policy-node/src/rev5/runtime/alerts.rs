//! The alert queue (`WTC-20`, `NCH-16`, `API-18`).

use serde_json::{json, Value};
use std::collections::{BTreeMap, VecDeque};

/// The most events that the queue holds. No peer can make `/events` longer.
const CAPACITY: usize = 1024;

#[derive(PartialEq)]
enum Key {
    Spend { txid: String, outpoint: String },
    /// A peer and the channel high-water of its reject.
    Stale(u16, u64),
}

struct Event {
    seq: u64,
    key: Key,
    body: Value,
}

#[derive(Default)]
pub(super) struct Alerts {
    events: VecDeque<Event>,
    /// The highest sequence number ever assigned.
    cursor: u64,
    /// The highest high-water with a reject, and the count of rejects, of each peer.
    peers: BTreeMap<u16, (u64, u64)>,
}

impl Alerts {
    /// A spend that is still in the queue is not added again.
    pub(super) fn spend(&mut self, kind: &str, txid: &str, outpoint: &str, script: &str) {
        let key = Key::Spend { txid: txid.into(), outpoint: outpoint.into() };
        if self.events.iter().all(|event| event.key != key) {
            let body = json!({"kind": kind, "spend_txid": txid, "outpoint": outpoint, "script": script});
            self.append(key, body);
        }
    }

    /// Counts a stale envelope of `peer`, judged when the channel's high-water was `water`. One
    /// high-water has one event at most, which later rejects update in place.
    pub(super) fn stale(&mut self, peer: u16, sent: u64, water: u64) {
        let before = self.peers.get(&peer).copied();
        let count = before.map_or(0, |(_, count)| count).saturating_add(1);
        let latest = before.map_or(water, |(old, _)| old.max(water));
        self.peers.insert(peer, (latest, count));
        let body = json!({"kind": "CHANNEL_FRESHNESS_REJECT", "peer_node_id": peer,
            "reject_count": count, "skew_secs": i128::from(sent) - i128::from(water)});
        let key = Key::Stale(peer, water);
        match before {
            Some((old, _)) if water < old => {}
            Some((old, _)) if water == old => {
                if let Some(event) = self.events.iter_mut().find(|event| event.key == key) {
                    event.body = body;
                }
            }
            _ => self.append(key, body),
        }
    }

    /// At capacity a spend replaces the oldest event, and a diagnostic only the oldest diagnostic. With
    /// no diagnostic to replace, it is dropped and its number stays spent.
    fn append(&mut self, key: Key, body: Value) {
        let Some(seq) = self.cursor.checked_add(1) else { return };
        self.cursor = seq;
        if self.events.len() >= CAPACITY {
            let oldest = match key {
                Key::Spend { .. } => Some(0),
                Key::Stale(..) => {
                    self.events.iter().position(|event| matches!(event.key, Key::Stale(..)))
                }
            };
            let Some(oldest) = oldest else { return };
            self.events.remove(oldest);
        }
        self.events.push_back(Event { seq, key, body });
    }

    /// The answer of `/events?since=`.
    pub(super) fn since(&self, since: u64) -> Value {
        let events = self.events.iter().filter(|event| event.seq > since);
        json!({"alerts": events.map(|event| &event.body).collect::<Vec<_>>(), "cursor": self.cursor})
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn held(alerts: &Alerts, kind: &str) -> Vec<Value> {
        let all = alerts.since(0)["alerts"].as_array().unwrap().clone();
        assert!(all.len() <= 1024, "{} events", all.len());
        all.into_iter().filter(|event| event["kind"] == kind).collect()
    }

    #[test]
    fn a_peer_fills_no_queue_and_displaces_no_spend() {
        let mut alerts = Alerts::default();
        alerts.spend("RECOVERY_PATH_SPEND", "aa", "bb:0", "00");
        for water in 1..=5_000 {
            alerts.stale(3, 0, water);
        }
        assert_eq!(held(&alerts, "RECOVERY_PATH_SPEND").len(), 1);
        let rejects = held(&alerts, "CHANNEL_FRESHNESS_REJECT");
        assert_eq!((rejects.len(), &rejects[1022]["reject_count"]), (1023, &json!(5_000)));
        assert_eq!(alerts.since(5_000), json!({"alerts": [rejects[1022]], "cursor": 5_001}));

        for spend in 0..1_024 {
            alerts.spend("UNRECOGNIZED_SPEND", &spend.to_string(), "bb:0", "00");
        }
        assert_eq!(held(&alerts, "UNRECOGNIZED_SPEND").len(), 1_024);
        alerts.stale(3, 0, 6_000);
        assert_eq!(held(&alerts, "UNRECOGNIZED_SPEND").len(), 1_024);
        assert_eq!(alerts.since(6_025), json!({"alerts": [], "cursor": 6_026}));
        // An evicted spend can be told again, and one still held is not.
        alerts.spend("UNRECOGNIZED_SPEND", "1", "bb:0", "00");
        assert_eq!(alerts.since(0)["cursor"], 6_026);
        alerts.spend("RECOVERY_PATH_SPEND", "aa", "bb:0", "00");
        assert_eq!(held(&alerts, "RECOVERY_PATH_SPEND").len(), 1);
    }

    #[test]
    fn rejects_at_one_high_water_share_one_event() {
        let mut alerts = Alerts::default();
        for (sent, water) in [(1, 50), (2, 50), (3, 40), (9, 50)] {
            alerts.stale(2, sent, water);
        }
        let event = json!({"kind": "CHANNEL_FRESHNESS_REJECT", "peer_node_id": 2,
            "reject_count": 4, "skew_secs": -41});
        assert_eq!(alerts.since(0), json!({"alerts": [event], "cursor": 1}));
    }
}
