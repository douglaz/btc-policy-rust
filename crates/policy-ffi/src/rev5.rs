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
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Reply {
    pub code: String,
    pub first_seen: u64,
    pub remaining: u64,
    pub release_until: u64,
    pub locked_down: bool,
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
            .send(WorkerCmd::Create {
                cfg,
                rev5: true,
                tx,
            })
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

    fn engine() -> Engine {
        Engine::new(&Config {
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
        })
        .unwrap()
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
        let cases: [(Edit, &str, bool); 12] = [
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
            (|c| c.malformed = true, "undecodable", false),
            (|c| c.oversize = true, "oversize", false),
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
}
