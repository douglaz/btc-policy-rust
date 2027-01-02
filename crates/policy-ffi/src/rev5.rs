use super::{
    policy_bytes_free, policy_rev5_step, policy_session_free, runtime, FfiError, PolicySession,
    WorkerCmd,
};
use serde::{Deserialize, Serialize};
use std::{ptr, sync::mpsc};

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Config {
    pub hot_max_tx: u64,
    pub hot_max_window: u64,
    pub hot_window: u64,
    pub hold: u64,
    pub slack: u64,
    pub duress_delay: u64,
    pub epsilon: u64,
    pub delivery_horizon: u64,
    pub max_age: u64,
    pub refresh_age: u64,
    pub refresh_rate: u64,
    pub coverage: u8,
    pub escape_floor: u64,
    pub threshold: u8,
    pub self_id: u16,
    pub pin_attempts: usize,
    pub pin_window: u64,
    pub pin_backoff: Vec<u64>,
    pub pin_lockout: u64,
}

/// A check that every honest member decides alike. The core orders these around the Hot cap.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Violation {
    Consistency,
    Sighash,
    UserSignature,
    Prevout,
    Ownership,
    Replacement,
    Destination,
    Change,
    Fee,
    HotBudget,
    TransactionClass,
}

/// The authorized transaction in this node's mempool that a release would replace.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Resident {
    pub refresh: bool,
    pub coins: Vec<String>,
    pub fee: u64,
}

/// What a request adds to the history that a guardian keeps for its lifetime (`STO-7`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct History {
    /// Escape accounting records, and the inputs that they name.
    pub records: u64,
    pub refs: u64,
    /// Transactions, and the inputs that lead to their ancestors.
    pub entries: u64,
    pub edges: u64,
    pub bytes: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Command {
    pub kind: String,
    pub now: u64,
    pub elapsed: u64,
    pub id: String,
    pub escape: String,
    pub nonce: String,
    pub carrier: String,
    pub signature: String,
    pub claim: String,
    pub outer_stale: bool,
    pub seen: u64,
    pub peer: Option<u16>,
    pub timestamp: u64,
    pub pin: u8,
    pub expiry: u64,
    pub coins: Vec<String>,
    #[serde(default)]
    pub escape_coins: Vec<String>,
    pub fee: u64,
    pub hot_charge: u64,
    pub age: u64,
    pub size: u64,
    pub present: bool,
    pub escape_amount: u64,
    pub vault_amount: u64,
    #[serde(default)]
    pub refresh: bool,
    /// Local identifier for an exact match of the PSBT bytes and commitment context.
    #[serde(default)]
    pub key: String,
    #[serde(default)]
    pub oversize: bool,
    /// The outbound queue has no room for the relay of this request to every peer.
    #[serde(default)]
    pub crowded: bool,
    #[serde(default)]
    pub malformed: bool,
    #[serde(default)]
    pub subordinated: bool,
    #[serde(default)]
    pub early: Option<Violation>,
    #[serde(default)]
    pub late: Option<Violation>,
    #[serde(default)]
    pub escape_violation: Option<Violation>,
    #[serde(default)]
    pub resident: Option<Resident>,
    #[serde(default)]
    pub history: History,
    /// What the exact key takes while it is live.
    #[serde(default)]
    pub key_bytes: u64,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Reply {
    pub code: String,
    pub first_seen: u64,
    pub remaining: u64,
    pub release_until: u64,
    pub locked_down: bool,
    pub history_used: u8,
    pub pending: Vec<String>,
    pub delay: u64,
    pub relay: bool,
}

pub struct Engine {
    id: u64,
}

impl Engine {
    pub fn new(config: &Config) -> Result<Self, FfiError> {
        let (tx, rx) = mpsc::sync_channel(1);
        let cfg =
            serde_json::to_vec(config).map_err(|_| FfiError::WireDecode("revision-five config"))?;
        runtime()?
            .tx
            .send(WorkerCmd::Create { cfg, tx })
            .map_err(|_| FfiError::InitFailed(99))?;
        Ok(Self {
            id: rx.recv().map_err(|_| FfiError::InitFailed(99))??,
        })
    }

    pub fn step(&self, command: &Command, commit: bool) -> Result<Reply, FfiError> {
        let (tx, rx) = mpsc::sync_channel(1);
        let act = serde_json::to_vec(command)
            .map_err(|_| FfiError::WireDecode("revision-five action"))?;
        runtime()?
            .tx
            .send(WorkerCmd::Rev5Step {
                id: self.id,
                act,
                commit,
                tx,
            })
            .map_err(|_| FfiError::InitFailed(99))?;
        rx.recv().map_err(|_| FfiError::InitFailed(99))?
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        if let Ok(runtime) = runtime() {
            let _ = runtime.tx.send(WorkerCmd::DropSession { id: self.id });
        }
    }
}

pub(super) fn invoke(
    prior: *mut PolicySession,
    act: &[u8],
    commit: bool,
) -> Result<(Reply, Option<*mut PolicySession>), FfiError> {
    let (mut next, mut raw, mut length) = (ptr::null_mut(), ptr::null_mut(), 0);
    // The owner thread owns both state references and any returned reply buffer.
    unsafe {
        let code = policy_rev5_step(
            prior,
            act.as_ptr(),
            act.len(),
            &mut next,
            &mut raw,
            &mut length,
        );
        if code != 0 || next.is_null() || raw.is_null() {
            // Either may be null here, which both of these accept.
            policy_session_free(next);
            policy_bytes_free(raw);
            return Err(FfiError::Malformed(code));
        }
        let result = serde_json::from_slice(std::slice::from_raw_parts(raw, length));
        policy_bytes_free(raw);
        match result {
            Ok(reply) if commit => {
                policy_session_free(prior);
                Ok((reply, Some(next)))
            }
            Ok(reply) => {
                policy_session_free(next);
                Ok((reply, None))
            }
            Err(_) => {
                policy_session_free(next);
                Err(FfiError::WireDecode("revision-five reply"))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A guardian that gives every Spend both its steps, one right after the other.
    struct Guardian(Engine);

    impl Guardian {
        fn step(&self, command: &Command, commit: bool) -> Result<Reply, FfiError> {
            if command.kind == "admit" && !command.refresh {
                let arm = Command {
                    kind: "arm".into(),
                    ..command.clone()
                };
                let reply = self.0.step(&arm, commit)?;
                if reply.code != "armed" {
                    return Ok(reply);
                }
            }
            self.0.step(command, commit)
        }
    }

    fn engine() -> Guardian {
        let engine = Engine::new(&Config {
            hot_max_tx: 100,
            hot_max_window: 150,
            hot_window: 3600,
            hold: 15,
            slack: 10,
            duress_delay: 60,
            epsilon: 1,
            delivery_horizon: 5,
            max_age: 600,
            refresh_age: 100,
            refresh_rate: 100,
            coverage: 95,
            escape_floor: 1,
            threshold: 2,
            self_id: 0,
            pin_attempts: 5,
            pin_window: 600,
            pin_backoff: vec![0],
            pin_lockout: 600,
        });
        Guardian(engine.unwrap())
    }

    fn spend(nonce: &str) -> Command {
        Command {
            kind: "admit".into(),
            now: 1000,
            seen: 1000,
            expiry: 1300,
            nonce: nonce.into(),
            id: format!("id-{nonce}"),
            escape: format!("escape-{nonce}"),
            key: format!("key-{nonce}"),
            signature: format!("signature-{nonce}"),
            carrier: format!("carrier-{nonce}"),
            coins: vec![format!("coin-{nonce}")],
            escape_coins: vec![format!("coin-{nonce}")],
            pin: 1,
            present: true,
            hot_charge: 60,
            escape_amount: 95,
            vault_amount: 100,
            ..Command::default()
        }
    }

    type Edit = fn(&mut Command);

    #[test]
    fn each_refusal_keeps_its_code_and_relays_only_where_its_gate_says() {
        let cases: [(Edit, &str, bool); 15] = [
            (
                |c| c.early = Some(Violation::Destination),
                "destination",
                false,
            ),
            (|c| c.early = Some(Violation::Fee), "fee", false),
            (|c| c.early = Some(Violation::Sighash), "sighash", false),
            (
                |c| c.early = Some(Violation::UserSignature),
                "user_signature",
                false,
            ),
            (
                |c| c.late = Some(Violation::TransactionClass),
                "class",
                false,
            ),
            (
                |c| c.escape_violation = Some(Violation::Fee),
                "escape:fee",
                false,
            ),
            (
                |c| c.escape_coins = vec!["another".into()],
                "escape:consistency",
                false,
            ),
            (
                |c| c.escape_coins.push("another".into()),
                "escape:consistency",
                false,
            ),
            (|c| c.malformed = true, "undecodable", false),
            (|c| c.oversize = true, "oversize", false),
            (|c| c.crowded = true, "outbox", false),
            (|c| c.hot_charge = 101, "hot_tx", true),
            (|c| c.present = false, "preflight", true),
            (|c| c.pin = 0, "pin", true),
            (|c| c.expiry = 1004, "horizon", true),
        ];
        for (index, (edit, code, relay)) in cases.into_iter().enumerate() {
            let engine = engine();
            let mut command = spend(&index.to_string());
            edit(&mut command);
            let reply = engine.step(&command, true).unwrap();
            assert_eq!((reply.code.as_str(), reply.relay), (code, relay));
            assert_eq!(engine.step(&command, true).unwrap().code, "replay");
        }
        let refresh = Command {
            refresh: true,
            hot_charge: 0,
            age: 100,
            ..spend("refresh")
        };
        let engine = engine();
        engine.step(&spend("pending"), true).unwrap();
        let reply = engine.step(&refresh, true).unwrap();
        assert_eq!((reply.code.as_str(), reply.relay), ("subordinated", true));
    }

    #[test]
    fn a_resubmitted_spend_gets_its_first_answer_and_is_charged_once() {
        let engine = engine();
        let first = engine.step(&spend("a"), true).unwrap();
        assert_eq!(first.code, "accepted");
        let again = Command {
            now: 1005,
            seen: 1005,
            nonce: "b".into(),
            ..spend("a")
        };
        let reply = engine.step(&again, true).unwrap();
        assert_eq!((reply.code.as_str(), reply.relay), ("repeated", true));
        assert_eq!(
            (reply.first_seen, reply.remaining),
            (first.first_seen, first.remaining)
        );
        // The window of 150 still has room for a second charge of 60, but not for a third.
        assert_eq!(engine.step(&spend("c"), true).unwrap().code, "accepted");
        assert_eq!(engine.step(&spend("d"), true).unwrap().code, "hot_window");
    }

    #[test]
    fn a_policy_refusal_leaves_no_holder_to_count() {
        let engine = engine();
        let from_peer = |command: &Command| Command {
            kind: "receipt".into(),
            peer: Some(1),
            ..command.clone()
        };
        let mut refused = spend("a");
        refused.pin = 2;
        refused.early = Some(Violation::Destination);
        engine.step(&refused, true).unwrap();
        engine.step(&from_peer(&refused), true).unwrap();
        // A quorum of holders with the duress PIN would have started the Lockdown countdown.
        let tick = |now| Command {
            kind: "tick".into(),
            now,
            ..Command::default()
        };
        assert!(!engine.step(&tick(1100), true).unwrap().locked_down);
        let mut staged = spend("b");
        staged.pin = 2;
        (staged.now, staged.seen, staged.expiry) = (1100, 1100, 1400);
        engine.step(&staged, true).unwrap();
        engine.step(&from_peer(&staged), true).unwrap();
        assert!(engine.step(&tick(1200), true).unwrap().locked_down);
    }

    #[test]
    fn a_staged_refusal_can_select_an_already_open_escape_by_its_id() {
        let engine = engine();
        let receipt = |command: &Command| Command {
            kind: "receipt".into(),
            peer: Some(1),
            ..command.clone()
        };
        let open = spend("original");
        assert_eq!(engine.step(&open, true).unwrap().code, "accepted");
        engine.step(&receipt(&open), true).unwrap();

        let refused = Command {
            escape: open.escape.clone(),
            coins: open.coins,
            escape_coins: open.escape_coins,
            pin: 2,
            ..spend("alternate")
        };
        assert_eq!(engine.step(&refused, true).unwrap().code, "identity");
        engine.step(&receipt(&refused), true).unwrap();
        let release = Command {
            kind: "release".into(),
            id: refused.escape,
            now: 1015,
            present: true,
            escape_amount: 95,
            vault_amount: 100,
            fee: 100,
            size: 100,
            ..Command::default()
        };
        assert_eq!(engine.step(&release, false).unwrap().code, "release");
    }

    /// One command at a wall time, with a monotonic clock that started at 1000.
    fn at(now: u64, command: Command) -> Command {
        Command {
            now,
            seen: now,
            elapsed: (now - 1000) * 1000,
            expiry: now + 300,
            ..command
        }
    }

    fn of_coin(id: &str) -> Command {
        Command {
            coins: vec!["coin".into()],
            escape_coins: vec!["coin".into()],
            ..spend(id)
        }
    }

    fn refresh(id: &str, fee: u64) -> Command {
        Command {
            refresh: true,
            hot_charge: 0,
            age: 100,
            size: 100,
            fee,
            escape: String::new(),
            coins: vec!["coin".into(), "other".into()],
            ..spend(id)
        }
    }

    #[test]
    fn history_excludes_the_live_replay_index_and_its_pruning() {
        let node = engine();
        let half = 64 * 1024 * 1024;
        let mut fresh = refresh("charged", 1);
        fresh.history.bytes = half - 1;
        fresh.key_bytes = 1024;
        let accepted = node.step(&fresh, true).unwrap();
        assert_eq!((accepted.code.as_str(), accepted.history_used), ("accepted", 0));

        let replay = Command { nonce: "replay".into(), ..fresh.clone() };
        let repeated = node.step(&replay, true).unwrap();
        assert_eq!((repeated.code.as_str(), repeated.history_used), ("repeated", 0));
        let pruned = Command { kind: "tick".into(), now: fresh.expiry + 1, ..Command::default() };
        assert_eq!(node.step(&pruned, true).unwrap().history_used, 0);

        let mut later = refresh("later", 1);
        later.now = pruned.now;
        later.expiry = later.now + 300;
        later.key.clone_from(&fresh.key);
        later.history.bytes = 1;
        later.early = Some(Violation::Destination);
        let refused = node.step(&later, true).unwrap();
        assert_eq!((refused.code.as_str(), refused.history_used), ("destination", 50));
    }

    fn relayed(now: u64, command: &Command) -> Command {
        Command {
            kind: "receipt".into(),
            peer: Some(1),
            now,
            ..command.clone()
        }
    }

    fn release(id: &str, now: u64) -> Command {
        Command {
            kind: "release".into(),
            id: id.into(),
            fee: 100,
            size: 100,
            ..at(now, spend(id))
        }
    }

    fn plain(kind: &str, id: &str, now: u64) -> Command {
        Command {
            kind: kind.into(),
            id: id.into(),
            ..at(now, Command::default())
        }
    }

    fn code(engine: &Guardian, command: &Command) -> String {
        engine.step(command, true).unwrap().code
    }

    /// Admit a request, and let a peer relay a Spend back so that its quorum opens it.
    fn open(engine: &Guardian, command: &Command) {
        assert_eq!(code(engine, command), "accepted");
        if !command.refresh {
            code(engine, &relayed(command.now, command));
        }
    }

    #[test]
    fn a_released_spend_stops_no_later_spend_or_refresh_of_its_coin() {
        let engine = engine();
        open(&engine, &at(1000, of_coin("a")));
        assert_eq!(code(&engine, &release("id-a", 1015)), "release");
        open(&engine, &at(5000, of_coin("b")));
        assert_eq!(code(&engine, &release("id-b", 5015)), "release");
        open(&engine, &at(9000, refresh("c", 5)));
        assert_eq!(code(&engine, &release("id-c", 9000)), "release");
    }

    #[test]
    fn only_a_higher_fee_refresh_replaces_a_resident_one_of_the_same_coins() {
        let engine = engine();
        open(&engine, &at(1000, refresh("a", 5)));
        assert_eq!(code(&engine, &release("id-a", 1000)), "release");
        open(&engine, &at(1001, refresh("b", 50)));
        let over = |refresh, coins: &[&str], fee| Command {
            fee: 50,
            resident: Some(Resident {
                refresh,
                coins: coins.iter().map(ToString::to_string).collect(),
                fee,
            }),
            ..release("id-b", 1001)
        };
        let same = ["coin", "other"];
        for refused in [
            over(true, &same, 50),
            over(true, &same, 51),
            over(true, &["other", "coin"], 5),
            over(true, &["coin"], 5),
            over(false, &same, 5),
        ] {
            assert_eq!(code(&engine, &refused), "replacement");
        }
        assert_eq!(code(&engine, &over(true, &same, 49)), "release");
    }

    #[test]
    fn a_wall_step_frees_no_hot_budget() {
        let engine = engine();
        for id in ["a", "b"] {
            open(&engine, &at(1000, spend(id)));
            assert_eq!(code(&engine, &release(&format!("id-{id}"), 1015)), "release");
        }
        let on = |id: &str, now, elapsed| Command {
            elapsed,
            ..at(now, spend(id))
        };
        // Two charges of 60 are booked in a window of 150 sats and 3600 seconds.
        let window = 3_600_000;
        assert_eq!(code(&engine, &on("c", 4601, 16_000)), "hot_window");
        assert_eq!(code(&engine, &on("d", 4602, window)), "hot_window");
        assert_eq!(code(&engine, &on("e", 4603, window + 1)), "accepted");

        let behind = self::engine();
        for id in ["a", "b"] {
            open(&behind, &at(1000, spend(id)));
        }
        let back = Command {
            now: 990,
            expiry: 1400,
            ..on("c", 1000, window + 1)
        };
        assert_eq!(code(&behind, &back), "hot_window");
    }

    #[test]
    fn a_charge_that_was_never_exposed_is_refunded_after_its_expiry() {
        let engine = engine();
        open(&engine, &at(1000, spend("sent")));
        assert_eq!(code(&engine, &release("id-sent", 1015)), "release");
        // No peer relays the second one, so this guardian never signs it.
        assert_eq!(code(&engine, &at(1000, spend("unopened"))), "accepted");
        assert_eq!(code(&engine, &at(1300, spend("a"))), "hot_window");
        assert_eq!(code(&engine, &at(1301, spend("b"))), "accepted");
        assert_eq!(code(&engine, &at(1301, spend("c"))), "hot_window");
    }

    #[test]
    fn a_full_hot_ledger_is_named_and_empties_with_the_window() {
        let engine = engine();
        let free = |n: u64, now| Command {
            hot_charge: 0,
            ..at(now, spend(&n.to_string()))
        };
        // Each thousand has expired, and left the registry, before the next one comes.
        let time = |n: u64| 1000 + n / 1000 * 301;
        for n in 0..4096 {
            open(&engine, &free(n, time(n)));
            let sent = release(&format!("id-{n}"), time(n) + 15);
            assert_eq!(code(&engine, &sent), "release");
        }
        let full = engine.step(&free(4096, time(4096)), true).unwrap();
        assert_eq!((full.code.as_str(), full.relay), ("hot_ledger", true));
        // The first thousand charges end a window after their acceptance.
        assert_eq!(code(&engine, &free(4097, 4601)), "accepted");
    }

    #[test]
    fn every_selected_escape_of_one_coin_is_released() {
        let engine = engine();
        for id in ["a", "b"] {
            let duress = Command {
                pin: 2,
                ..of_coin(id)
            };
            open(&engine, &at(1000, duress));
        }
        for id in ["escape-a", "escape-b"] {
            assert_eq!(code(&engine, &release(id, 1014)), "release");
        }
    }

    #[test]
    fn an_escape_outlives_its_commitment_until_its_window_closes() {
        let engine = engine();
        let duress = Command {
            pin: 2,
            ..at(1000, spend("a"))
        };
        assert_eq!(code(&engine, &duress), "accepted");
        // The quorum completes five seconds before the commitment expires at 1300. `T` is then
        // now, and the window lasts another 10 seconds.
        code(&engine, &relayed(1295, &duress));
        assert_eq!(code(&engine, &release("escape-a", 1305)), "release");
        assert_eq!(code(&engine, &release("escape-a", 1306)), "unknown");
    }

    fn locked(engine: &Guardian, now: u64) -> bool {
        engine.step(&plain("tick", "", now), true).unwrap().locked_down
    }

    /// When the lock comes, in seconds after 1000.
    fn locks_at(engine: &Guardian) -> u64 {
        (1000..1200)
            .find(|now| locked(engine, *now))
            .unwrap()
            - 1000
    }

    #[test]
    fn the_cutoff_counts_from_the_first_duress_record_and_from_a_settled_spend() {
        // A second Carrier of one commitment, now with the Normal PIN, completes the quorum.
        let engine = engine();
        let first = Command {
            pin: 2,
            ..at(1000, spend("a"))
        };
        assert_eq!(code(&engine, &first), "accepted");
        let second = Command {
            nonce: "b".into(),
            pin: 1,
            now: 1040,
            seen: 1040,
            ..first
        };
        assert_eq!(code(&engine, &second), "repeated");
        code(&engine, &relayed(1040, &second));
        assert_eq!(locks_at(&engine), 60);

        // A spend that fires at 1015 caps `T`, unless this node sent it.
        for (kind, lock) in [("settle", 14), ("sent", 20)] {
            let engine = self::engine();
            open(&engine, &at(1000, spend("a")));
            code(&engine, &plain(kind, "id-a", 1005));
            let duress = Command {
                pin: 2,
                ..spend("b")
            };
            open(&engine, &at(1006, duress));
            assert_eq!(locks_at(&engine), lock);
        }
    }

    #[test]
    fn a_corrected_clock_brings_the_guardian_back() {
        let engine = engine();
        let ahead = plain("tick", "", 5000);
        code(&engine, &ahead);
        let envelope = Command {
            peer: Some(1),
            timestamp: 1010,
            ..plain("channel", "", 1010)
        };
        assert_eq!(code(&engine, &envelope), "ok");
        let duress = Command {
            pin: 2,
            ..at(1010, spend("a"))
        };
        open(&engine, &duress);
        // The spend itself fires at 1025, which caps `T`.
        assert_eq!(locks_at(&engine), 24);
        // The arm is for good, so a cutoff that the wrong clock reached stays reached.
        let armed = self::engine();
        open(&armed, &duress);
        code(&armed, &ahead);
        assert!(armed.step(&plain("tick", "", 1011), true).unwrap().locked_down);
    }

    #[test]
    fn a_commitment_that_a_wrong_clock_removed_stays_out_and_keeps_its_duress_bit() {
        let engine = engine();
        let first = Command {
            pin: 2,
            ..at(1000, spend("a"))
        };
        assert_eq!(code(&engine, &first), "accepted");
        code(&engine, &plain("tick", "", 5000));
        let again = Command {
            now: 1020,
            seen: 1020,
            elapsed: 20_000,
            nonce: "b".into(),
            pin: 1,
            ..first
        };
        assert_eq!(code(&engine, &again), "identity");
        code(&engine, &relayed(1021, &again));
        assert_eq!(code(&engine, &release("id-a", 1022)), "unknown");
        assert_eq!(locks_at(&engine), 60);
    }

    #[test]
    fn the_ratchet_closes_a_hot_window_and_brings_a_later_cutoff_forward() {
        let engine = engine();
        open(&engine, &at(2000, spend("ahead")));
        open(&engine, &at(1001, spend("a")));
        assert_eq!(code(&engine, &release("id-a", 1020)), "closed");
        let duress = Command {
            pin: 2,
            hot_charge: 0,
            ..at(1021, spend("b"))
        };
        assert_eq!(code(&engine, &duress), "accepted");
        let decided = engine.step(&relayed(1021, &duress), true).unwrap();
        assert!(decided.locked_down);
    }

    #[test]
    fn an_escape_waits_for_its_window_after_an_early_lockdown_and_then_leaves() {
        let duress = |now| Command {
            pin: 2,
            hot_charge: 0,
            ..at(now, spend("b"))
        };
        // The ratchet is past `T` when a holder decision writes it.
        let ratchet = engine();
        open(&ratchet, &at(2000, spend("ahead")));
        open(&ratchet, &duress(1021));
        // The clock reads a time inside the window once, and is corrected.
        let spike = engine();
        open(&spike, &duress(1021));
        code(&spike, &plain("tick", "", 1040));
        // Alone, the spend of the second one fires at 1036, which caps its `T`.
        for (engine, opens) in [(ratchet, 1081), (spike, 1035)] {
            let ask = |now| engine.step(&release("escape-b", now), true).unwrap();
            for early in [1022, opens - 1] {
                let reply = ask(early);
                assert_eq!((reply.code.as_str(), reply.locked_down), ("waiting", true));
            }
            for due in [opens, opens + 10] {
                let reply = ask(due);
                assert_eq!(
                    (reply.code.as_str(), reply.release_until),
                    ("release", opens + 10)
                );
            }
            assert_eq!(ask(opens + 11).code, "waiting");
        }
    }

    /// `NCH-29`, `SPN-23`: Lockdown admits nothing new, but the last receipt of a Carrier staged before
    /// it still brings that Carrier's decision. The reply is the same under both PINs.
    #[test]
    fn a_receipt_after_lockdown_brings_the_decision_that_is_still_due() {
        let staged = |engine: &Guardian, nonce: &str, pin| {
            let carrier = Command {
                pin,
                hot_charge: 0,
                ..at(1001, spend(nonce))
            };
            assert_eq!(code(engine, &carrier), "accepted");
            carrier
        };
        let run = |pin| {
            let engine = engine();
            // This one expires first of all, and its spend's window caps `T` at 1014.
            let first = Command {
                pin: 2,
                expiry: 1025,
                ..at(1000, spend("a"))
            };
            open(&engine, &first);
            let last = staged(&engine, "b", pin);
            let chain = ["c", "d", "e", "f", "g", "h"].map(|nonce| staged(&engine, nonce, 1));
            let late = staged(&engine, "late", 2);
            assert!(locked(&engine, 1014));
            for new in [spend("new"), refresh("new", 5)] {
                assert_eq!(code(&engine, &at(1015, new)), "lockdown");
            }
            assert_eq!(code(&engine, &release("escape-b", 1020)), "waiting");
            let reply = engine.step(&relayed(1020, &last), true).unwrap();
            // A decision after `T` writes the present time (`DUR-13`), and with it the window of
            // every selected Escape (`DUR-20`).
            let opened = engine.step(&release("escape-b", 1030), true).unwrap();
            assert_eq!(code(&engine, &release("id-b", 1025)), "waiting");
            for (carrier, now) in chain.iter().zip((1030..).step_by(10)) {
                code(&engine, &relayed(now, carrier));
            }
            let kept = engine.step(&release("escape-a", 1090), true).unwrap();
            assert_eq!((kept.code.as_str(), kept.release_until), ("release", 1090));
            assert_eq!(code(&engine, &release("escape-a", 1091)), "unknown");
            // No later decision opens a window that has closed (`SPN-41`).
            code(&engine, &relayed(1100, &late));
            assert_eq!(code(&engine, &release("escape-b", 1100)), "waiting");
            assert_eq!(code(&engine, &release("escape-late", 1110)), "release");
            (reply, opened.code)
        };
        let ((normal, closed), (duress, opened)) = (run(1), run(2));
        assert_eq!((closed.as_str(), opened.as_str()), ("waiting", "release"));
        assert_eq!(format!("{normal:?}"), format!("{duress:?}"));
    }

    #[test]
    fn a_nonce_is_pruned_by_an_accept_after_both_its_clocks_and_never_returns() {
        let run = |elapsed| {
            let engine = engine();
            let first = at(1000, spend("a"));
            assert_eq!(code(&engine, &first), "accepted");
            let ahead = Command {
                elapsed,
                ..at(5000, spend("b"))
            };
            assert_eq!(code(&engine, &ahead), "accepted");
            let back = Command {
                now: 1010,
                seen: 1010,
                elapsed,
                ..first
            };
            code(&engine, &back)
        };
        assert_eq!((run(299_999), run(300_000)), ("replay".into(), "expiry".into()));

        // A peer's copy makes a holder only before the monotonic deadline of its Carrier.
        for (elapsed, answer) in [(299_999, "release"), (300_000, "waiting")] {
            let engine = engine();
            let first = at(1000, spend("a"));
            assert_eq!(code(&engine, &first), "accepted");
            let receipt = Command {
                elapsed,
                ..relayed(1010, &first)
            };
            code(&engine, &receipt);
            assert_eq!(code(&engine, &release("id-a", 1015)), answer);
        }
    }

    /// `CNF-158` at gates 13, 14 and 16, by the clocks that each step reads. The request has the bytes
    /// of an accepted pair, or others. The pair's own quorum completes after it, or during its preflight.
    #[test]
    fn an_early_refusal_marks_its_exact_pair_from_gate_12_on() {
        let back = |command: Command| Command {
            now: 600,
            ..command
        };
        for (gate, during) in [(13, false), (14, false), (16, false), (16, true)] {
            for (pin, exact) in [(2, true), (2, false), (1, true), (0, true)] {
                let engine = engine();
                let first = at(1000, spend("a"));
                assert_eq!(code(&engine, &first), "accepted");
                if gate == 14 {
                    for n in 0..5 {
                        let wrong = Command {
                            pin: 0,
                            ..at(1000, spend(&format!("wrong-{n}")))
                        };
                        assert_eq!(code(&engine, &wrong), "pin");
                    }
                }
                let ruled = Command {
                    nonce: "b".into(),
                    ..first.clone()
                };
                let arm = Command {
                    kind: "arm".into(),
                    pin,
                    key: if exact { first.key.clone() } else { String::new() },
                    ..ruled.clone()
                };
                let step = |command: &Command| engine.0.step(command, true).unwrap();
                let quorum = || step(&relayed(1001, &first));
                // Only a clock that was set back makes the expiry too distant.
                let reply = if gate == 13 { step(&back(arm)) } else { step(&arm) };
                let reply = if (gate, pin) == (16, 0) {
                    assert_eq!(reply.code, "pin");
                    quorum();
                    reply
                } else if gate == 16 {
                    assert_eq!(reply.code, "armed");
                    if during {
                        quorum();
                    }
                    let reply = step(&back(ruled));
                    assert_eq!(reply.code, "expiry");
                    if !during {
                        quorum();
                    }
                    reply
                } else {
                    assert_eq!(reply.code, if gate == 13 { "expiry" } else { "pin_budget" });
                    quorum();
                    reply
                };
                assert!(reply.relay, "gate {gate} refuses, stages and relays");
                let frozen = pin == 2 && exact;
                let hot = engine.step(&release("id-a", 1015), false).unwrap();
                assert_eq!(hot.code == "release", !frozen, "gate {gate}, PIN {pin}");
                let mut before = 1001..1015;
                let sweeps = before.any(|now| code(&engine, &release("escape-a", now)) == "release");
                assert_eq!((sweeps, locked(&engine, 1015)), (frozen, frozen));
            }
        }
    }

    /// `STO-7`, `SPN-23` gate 20a: what is new needs room under every ceiling. A charge stays once the
    /// user's signatures have verified, and only the bytes of a live key come back.
    #[test]
    fn a_full_history_refuses_only_what_is_new() {
        const CEILING: u64 = 134_217_728;
        let sized = |command: Command, bytes, key_bytes| Command {
            history: History {
                bytes,
                ..History::default()
            },
            key_bytes,
            ..command
        };
        let engine = engine();
        let first = sized(spend("a"), CEILING / 2, 10);
        assert_eq!(code(&engine, &first), "accepted");
        let refused = Command {
            escape_violation: Some(Violation::Change),
            ..sized(spend("b"), CEILING / 4, 10)
        };
        assert_eq!(code(&engine, &refused), "escape:change");
        let unsigned = Command {
            early: Some(Violation::UserSignature),
            ..sized(spend("c"), CEILING / 8, 10)
        };
        assert_eq!(code(&engine, &unsigned), "user_signature");
        let rest = CEILING / 4 - 10;
        assert_eq!(code(&engine, &sized(spend("d"), rest, 1)), "history");
        assert_eq!(code(&engine, &sized(spend("e"), rest, 0)), "accepted");
        let again = Command {
            nonce: "f".into(),
            ..first
        };
        assert_eq!(code(&engine, &again), "repeated");
        let later = |id, bytes| at(1301, sized(spend(id), bytes, 0));
        assert_eq!(code(&engine, &later("g", 11)), "history");
        assert_eq!(code(&engine, &later("h", 10)), "accepted");

        let ceilings = [4_096, 262_144, 65_536, 262_144, CEILING];
        for (index, ceiling) in ceilings.into_iter().enumerate() {
            for (over, answer) in [(1, "history"), (0, "accepted")] {
                let mut row = [0; 5];
                row[index] = ceiling + over;
                let [records, refs, entries, edges, bytes] = row;
                let history = History {
                    records,
                    refs,
                    entries,
                    edges,
                    bytes,
                };
                for command in [spend("a"), refresh("a", 10)] {
                    let command = Command {
                        history: history.clone(),
                        ..command
                    };
                    let reply = self::engine().step(&command, true).unwrap();
                    assert_eq!((reply.code.as_str(), reply.relay), (answer, true));
                }
            }
        }
    }

    /// `SPN-31`, `SPN-45`: a Spend holds off every Refresh from gate 14 to its end, at each of the
    /// three readings, whatever its PIN and however late its end comes.
    #[test]
    fn a_spend_in_its_preflight_holds_off_every_refresh() {
        for (pin, end) in [(1, "abandon"), (2, "abandon"), (1, "admit"), (2, "admit")] {
            let engine = engine();
            open(&engine, &at(1000, refresh("due", 5)));
            assert_eq!(code(&engine, &release("id-due", 1000)), "release");
            let step = |kind: &str, now, command: Command| {
                let command = Command {
                    kind: kind.into(),
                    now,
                    ..command
                };
                engine.0.step(&command, true).unwrap().code
            };
            let coerced = |pin| Command {
                pin,
                present: false,
                ..at(1000, spend("a"))
            };
            let wrong = Command {
                nonce: "wrong".into(),
                ..coerced(0)
            };
            assert_eq!(step("arm", 1000, wrong), "pin");
            assert_eq!(code(&engine, &release("id-due", 1000)), "release");
            assert_eq!(step("arm", 1000, coerced(pin)), "armed");
            assert_eq!(code(&engine, &release("id-due", 1000)), "waiting");
            // At the later times its nonce has no clock left, and an accept prunes such nonces.
            for (now, id) in [(1001, "b"), (10_000, "c"), (10_001, "d")] {
                let late = Command {
                    elapsed: 1000 * now,
                    ..at(now, refresh(id, 5))
                };
                assert_eq!(step("ingress", now, late.clone()), "subordinated");
                assert_eq!(step("admit", now, late), "subordinated");
            }
            step(end, 10_002, coerced(pin));
            assert_eq!(step("ingress", 10_002, at(10_002, refresh("e", 5))), "ok");
        }
    }

    /// `SPN-45`, `SPN-38`, `DUR-11`, `CNF-31`: a Refresh waits for a pending Spend and for nothing else.
    /// The answers are the same under both PINs until `T`, which the quorum sets at 1060 after a refused
    /// Spend and at 1014 after an accepted one.
    #[test]
    fn a_refresh_waits_for_a_pending_spend_and_for_nothing_else() {
        for pin in [1, 2] {
            let ends: [(Edit, &str, &[&str], u64); 3] = [
                (|c| c.hot_charge = 101, "hot_tx", &[], 1060),
                (|c| (c.hot_charge, c.expiry) = (101, 1006), "hot_tx", &[], 1060),
                (|_| (), "accepted", &["subordinated", "waiting"], 1014),
            ];
            for (edit, answer, held, cutoff) in ends {
                let engine = engine();
                let mut first = Command { pin, ..at(1000, of_coin("a")) };
                edit(&mut first);
                open(&engine, &at(1000, refresh("due", 5)));
                assert_eq!(code(&engine, &first), answer);
                assert_eq!(code(&engine, &relayed(1000, &first)), "decided");
                // Admit one more Refresh, and release the newest that was accepted.
                let mut due = "due";
                let mut ask = |now, id| {
                    let admitted = code(&engine, &at(now, refresh(id, 5)));
                    due = if admitted == "accepted" { id } else { due };
                    [admitted, code(&engine, &release(&format!("id-{due}"), now))]
                };
                let passes = ["accepted", "release"];
                assert_eq!(ask(1007, "b"), if held.is_empty() { &passes } else { held });
                code(&engine, &plain("settle", "id-a", 1008));
                assert_eq!(ask(1008, "c"), passes);
                assert_eq!(ask(cutoff - 1, "d"), passes);
                let locked = ["lockdown", "waiting"];
                assert_eq!(ask(cutoff, "e"), if pin == 2 { locked } else { passes });
            }
        }
    }

    #[test]
    fn both_pins_get_the_same_answers_until_the_cutoff() {
        let run = |pin| {
            let engine = engine();
            let old = at(1000, spend("old"));
            let first = at(
                1030,
                Command {
                    pin,
                    ..of_coin("a")
                },
            );
            let again = Command {
                nonce: "again".into(),
                ..first.clone()
            };
            let other = Command {
                nonce: "other".into(),
                pin: 1,
                ..first.clone()
            };
            [
                old.clone(),
                relayed(1001, &old),
                first.clone(),
                relayed(1031, &first),
                release("id-old", 1031),
                again,
                at(1032, refresh("b", 5)),
                plain("settle", "id-a", 1033),
                plain("sent", "id-old", 1033),
                at(1034, refresh("c", 5)),
                release("id-c", 1034),
                other.clone(),
                relayed(1035, &other),
                at(1036, of_coin("d")),
                at(1037, spend("e")),
                release("id-a", 1043),
                release("escape-a", 1043),
                plain("tick", "", 1043),
            ]
            .map(|command| engine.step(&command, true).unwrap())
        };
        let (normal, duress) = (run(1), run(2));
        assert_eq!(normal[4].code, "closed");
        assert_eq!([&normal[9].code, &normal[10].code], ["accepted", "release"]);
        assert_eq!(format!("{normal:?}"), format!("{duress:?}"));
    }
}
