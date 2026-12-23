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
    // The owner thread owns both session references and any returned reply buffer.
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
