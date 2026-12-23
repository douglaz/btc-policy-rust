//! Safe Rust wrapper around the Lean 4 formally verified Protocol v2 kernel (`PolicyCore` + `BtcCodec`).
//!
//! All Lean runtime calls execute on one dedicated OS owner thread (`OnceLock` + `mpsc::sync_channel`),
//! enforcing `LEAN_ABORT_ON_PANIC=1`. Raw PINs and private keys never cross this boundary.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::ffi::c_void;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, OnceLock};
use std::thread;

#[repr(C)]
struct PolicySession(c_void);

extern "C" {
    fn policy_start() -> u32;
    fn policy_rev5_create(cfg: *const u8, cfg_len: usize, out: *mut *mut PolicySession) -> u32;
    fn policy_rev5_step(
        prior: *const PolicySession, act: *const u8, act_len: usize, next: *mut *mut PolicySession,
        reply: *mut *mut u8, reply_len: *mut usize,
    ) -> u32;
    fn policy_create(cfg: *const u8, cfg_len: usize, out: *mut *mut PolicySession) -> u32;
    fn policy_step(
        prior: *const PolicySession,
        act: *const u8,
        act_len: usize,
        next: *mut *mut PolicySession,
        reply: *mut *mut u8,
        reply_len: *mut usize,
    ) -> u32;
    fn policy_summary(
        session: *const PolicySession,
        now: u64,
        reply: *mut *mut u8,
        reply_len: *mut usize,
    ) -> u32;
    fn policy_dust_threshold(script: *const u8, script_len: usize) -> u64;
    fn policy_bip143_digest(req: *const u8, req_len: usize, out_digest: *mut u8) -> u32;
    fn policy_apply_carrier(
        prior: *const PolicySession,
        tag: u8,
        cutoff_at: u64,
        next: *mut *mut PolicySession,
    ) -> u32;
    fn policy_recovery_lock_ok(csv_blocks: u32, n_sequence: u32) -> u8;
    fn policy_freeze(
        prior: *const PolicySession,
        req: *const u8,
        req_len: usize,
        next: *mut *mut PolicySession,
        reply: *mut *mut u8,
        reply_len: *mut usize,
    ) -> u32;
    fn policy_lockdown_escape(
        prior: *const PolicySession,
        req: *const u8,
        req_len: usize,
        next: *mut *mut PolicySession,
        reply: *mut *mut u8,
        reply_len: *mut usize,
    ) -> u32;
    fn policy_session_free(session: *mut PolicySession);
    fn policy_bytes_free(bytes: *mut u8);
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FfiError {
    InitFailed(u32),
    Malformed(u32),
    SessionNotFound,
    WireDecode(&'static str),
}

impl std::fmt::Display for FfiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for FfiError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyConfig {
    pub hot_max_tx: u64,
    pub hot_max_window: u64,
    pub hot_window_secs: u64,
    pub max_fee_sats: u64,
    pub hold_secs: u64,
    pub duress_delay_secs: u64,
    pub dust_relay_fee: u64,
}

impl PolicyConfig {
    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(56);
        for v in [
            self.hot_max_tx,
            self.hot_max_window,
            self.hot_window_secs,
            self.max_fee_sats,
            self.hold_secs,
            self.duress_delay_secs,
            self.dust_relay_fee,
        ] {
            out.extend_from_slice(&v.to_le_bytes());
        }
        out
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TxClass {
    Hot,
    Escape,
    Refresh,
}

impl TxClass {
    fn to_code(self) -> u8 {
        match self {
            TxClass::Hot => 0,
            TxClass::Escape => 1,
            TxClass::Refresh => 2,
        }
    }
    fn from_code(b: u8) -> Result<Self, FfiError> {
        match b {
            0 => Ok(TxClass::Hot),
            1 => Ok(TxClass::Escape),
            2 => Ok(TxClass::Refresh),
            _ => Err(FfiError::WireDecode("invalid tx class")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PinVerdict {
    Invalid,
    Normal,
    Duress,
}

impl PinVerdict {
    fn to_code(self) -> u8 {
        match self {
            PinVerdict::Invalid => 0,
            PinVerdict::Normal => 1,
            PinVerdict::Duress => 2,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Refusal {
    None,
    LockedDown,
    Poisoned,
    InvalidPin,
    FeeCapExceeded,
    HotPerTxExceeded,
    HotWindowExceeded,
    DustOutput,
    InvalidShape,
    RefreshSubordinated,
}

impl Refusal {
    fn from_code(b: u8) -> Result<Self, FfiError> {
        match b {
            0 => Ok(Refusal::None),
            1 => Ok(Refusal::LockedDown),
            2 => Ok(Refusal::Poisoned),
            3 => Ok(Refusal::InvalidPin),
            4 => Ok(Refusal::FeeCapExceeded),
            5 => Ok(Refusal::HotPerTxExceeded),
            6 => Ok(Refusal::HotWindowExceeded),
            7 => Ok(Refusal::DustOutput),
            8 => Ok(Refusal::InvalidShape),
            9 => Ok(Refusal::RefreshSubordinated),
            _ => Err(FfiError::WireDecode("invalid refusal code")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxOut {
    pub amount: u64,
    pub script_pubkey: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    SignRequest {
        txid: Vec<u8>,
        tx_class: TxClass,
        outputs: Vec<TxOut>,
        fee: u64,
        verdict: PinVerdict,
        now: u64,
    },
    Tick {
        now: u64,
    },
    ChainReorg {
        new_height: u64,
        evicted_txids: Vec<Vec<u8>>,
        now: u64,
    },
    Poison,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicObs {
    pub accepted: bool,
    pub refusal: Refusal,
    pub status_tag: u8,
    pub emitted_signatures: u32,
    pub pending_count: u32,
    pub remaining_hot_budget: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Effect {
    AuthorizeSign {
        txid: Vec<u8>,
        tx_class: TxClass,
        hot_charge: u64,
    },
    EnterLockdown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepReply {
    pub obs: PublicObs,
    pub effects: Vec<Effect>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateSummary {
    pub locked_down: bool,
    pub poisoned: bool,
    pub armed: bool,
    pub chain_height: u64,
    pub pending_count: u32,
    pub remaining_hot_budget: u64,
}

fn push_compact_size(out: &mut Vec<u8>, n: u64) {
    if n < 253 {
        out.push(n as u8);
    } else if n <= 0xffff {
        out.push(0xfd);
        out.extend_from_slice(&(n as u16).to_le_bytes());
    } else if n <= 0xffff_ffff {
        out.push(0xfe);
        out.extend_from_slice(&(n as u32).to_le_bytes());
    } else {
        out.push(0xff);
        out.extend_from_slice(&n.to_le_bytes());
    }
}

fn push_var_bytes(out: &mut Vec<u8>, data: &[u8]) {
    push_compact_size(out, data.len() as u64);
    out.extend_from_slice(data);
}

fn encode_action(action: &Action) -> Vec<u8> {
    let mut out = Vec::new();
    match action {
        Action::SignRequest {
            txid,
            tx_class,
            outputs,
            fee,
            verdict,
            now,
        } => {
            out.push(0);
            push_var_bytes(&mut out, txid);
            out.push(tx_class.to_code());
            out.extend_from_slice(&fee.to_le_bytes());
            out.push(verdict.to_code());
            out.extend_from_slice(&now.to_le_bytes());
            push_compact_size(&mut out, outputs.len() as u64);
            for o in outputs {
                out.extend_from_slice(&o.amount.to_le_bytes());
                push_var_bytes(&mut out, &o.script_pubkey);
            }
        }
        Action::Tick { now } => {
            out.push(1);
            out.extend_from_slice(&now.to_le_bytes());
        }
        Action::ChainReorg {
            new_height,
            evicted_txids,
            now,
        } => {
            out.push(2);
            out.extend_from_slice(&new_height.to_le_bytes());
            out.extend_from_slice(&now.to_le_bytes());
            push_compact_size(&mut out, evicted_txids.len() as u64);
            for txid in evicted_txids {
                push_var_bytes(&mut out, txid);
            }
        }
        Action::Poison => {
            out.push(3);
        }
    }
    out
}

fn read_u8(buf: &[u8], pos: &mut usize) -> Result<u8, FfiError> {
    let b = *buf.get(*pos).ok_or(FfiError::WireDecode("short u8"))?;
    *pos += 1;
    Ok(b)
}

fn read_u32(buf: &[u8], pos: &mut usize) -> Result<u32, FfiError> {
    let slice = buf.get(*pos..*pos + 4).ok_or(FfiError::WireDecode("short u32"))?;
    *pos += 4;
    Ok(u32::from_le_bytes(slice.try_into().unwrap()))
}

fn read_u64(buf: &[u8], pos: &mut usize) -> Result<u64, FfiError> {
    let slice = buf.get(*pos..*pos + 8).ok_or(FfiError::WireDecode("short u64"))?;
    *pos += 8;
    Ok(u64::from_le_bytes(slice.try_into().unwrap()))
}

fn read_compact_size(buf: &[u8], pos: &mut usize) -> Result<usize, FfiError> {
    let tag = read_u8(buf, pos)?;
    let v = match tag {
        0..=252 => tag as u64,
        253 => {
            let s = buf.get(*pos..*pos + 2).ok_or(FfiError::WireDecode("short cs16"))?;
            *pos += 2;
            u16::from_le_bytes(s.try_into().unwrap()) as u64
        }
        254 => read_u32(buf, pos)? as u64,
        255 => read_u64(buf, pos)?,
    };
    usize::try_from(v).map_err(|_| FfiError::WireDecode("cs overflow"))
}

fn read_var_bytes(buf: &[u8], pos: &mut usize) -> Result<Vec<u8>, FfiError> {
    let len = read_compact_size(buf, pos)?;
    let slice = buf.get(*pos..*pos + len).ok_or(FfiError::WireDecode("short var_bytes"))?;
    *pos += len;
    Ok(slice.to_vec())
}

fn decode_step_reply(buf: &[u8]) -> Result<StepReply, FfiError> {
    let mut pos = 0;
    let accepted = read_u8(buf, &mut pos)? != 0;
    let refusal = Refusal::from_code(read_u8(buf, &mut pos)?)?;
    let status_tag = read_u8(buf, &mut pos)?;
    let emitted_signatures = read_u32(buf, &mut pos)?;
    let pending_count = read_u32(buf, &mut pos)?;
    let remaining_hot_budget = read_u64(buf, &mut pos)?;
    let n_effects = read_u32(buf, &mut pos)? as usize;
    let mut effects = Vec::with_capacity(n_effects);
    for _ in 0..n_effects {
        let tag = read_u8(buf, &mut pos)?;
        match tag {
            0 => {
                let tx_class = TxClass::from_code(read_u8(buf, &mut pos)?)?;
                let txid = read_var_bytes(buf, &mut pos)?;
                let hot_charge = read_u64(buf, &mut pos)?;
                effects.push(Effect::AuthorizeSign {
                    txid,
                    tx_class,
                    hot_charge,
                });
            }
            1 => effects.push(Effect::EnterLockdown),
            _ => return Err(FfiError::WireDecode("invalid effect tag")),
        }
    }
    if pos != buf.len() {
        return Err(FfiError::WireDecode("trailing reply bytes"));
    }
    Ok(StepReply {
        obs: PublicObs {
            accepted,
            refusal,
            status_tag,
            emitted_signatures,
            pending_count,
            remaining_hot_budget,
        },
        effects,
    })
}

fn decode_summary(buf: &[u8]) -> Result<StateSummary, FfiError> {
    let mut pos = 0;
    let locked_down = read_u8(buf, &mut pos)? != 0;
    let poisoned = read_u8(buf, &mut pos)? != 0;
    let armed = read_u8(buf, &mut pos)? != 0;
    let chain_height = read_u64(buf, &mut pos)?;
    let pending_count = read_u32(buf, &mut pos)?;
    let remaining_hot_budget = read_u64(buf, &mut pos)?;
    if pos != buf.len() {
        return Err(FfiError::WireDecode("trailing summary bytes"));
    }
    Ok(StateSummary {
        locked_down,
        poisoned,
        armed,
        chain_height,
        pending_count,
        remaining_hot_budget,
    })
}

enum WorkerCmd {
    Create {
        cfg: Vec<u8>,
        rev5: bool,
        tx: mpsc::SyncSender<Result<u64, FfiError>>,
    },
    Step {
        id: u64,
        act: Vec<u8>,
        commit: bool,
        tx: mpsc::SyncSender<Result<StepReply, FfiError>>,
    },
    Rev5Step {
        id: u64,
        act: Vec<u8>,
        commit: bool,
        tx: mpsc::SyncSender<Result<rev5::Reply, FfiError>>,
    },
    Summary {
        id: u64,
        now: u64,
        tx: mpsc::SyncSender<Result<StateSummary, FfiError>>,
    },
    Dust {
        script: Vec<u8>,
        tx: mpsc::SyncSender<u64>,
    },
    Bip143 {
        req: Vec<u8>,
        tx: mpsc::SyncSender<Result<[u8; 32], FfiError>>,
    },
    ApplyCarrier {
        id: u64,
        tag: u8,
        cutoff_at: u64,
        tx: mpsc::SyncSender<Result<(), FfiError>>,
    },
    RecoveryLock {
        csv_blocks: u32,
        n_sequence: u32,
        tx: mpsc::SyncSender<bool>,
    },
    Freeze {
        id: u64,
        req: Vec<u8>,
        tx: mpsc::SyncSender<Result<StepReply, FfiError>>,
    },
    LockdownEscape {
        id: u64,
        req: Vec<u8>,
        tx: mpsc::SyncSender<Result<StepReply, FfiError>>,
    },
    DropSession {
        id: u64,
    },
}

struct Runtime {
    tx: mpsc::SyncSender<WorkerCmd>,
}

static RUNTIME: OnceLock<Result<Runtime, FfiError>> = OnceLock::new();
static NEXT_ID: AtomicU64 = AtomicU64::new(1);

fn runtime() -> Result<&'static Runtime, FfiError> {
    let res = RUNTIME.get_or_init(|| {
        let (tx, rx) = mpsc::sync_channel::<WorkerCmd>(128);
        let (init_tx, init_rx) = mpsc::sync_channel::<Result<(), FfiError>>(1);
        thread::Builder::new()
            .name("lean-policy-kernel".into())
            .spawn(move || {
                // SAFETY: Single dedicated OS owner thread initializes Lean once before any call.
                let rc = unsafe { policy_start() };
                if rc != 0 {
                    let _ = init_tx.send(Err(FfiError::InitFailed(rc)));
                    return;
                }
                let _ = init_tx.send(Ok(()));
                let mut sessions: HashMap<u64, *mut PolicySession> = HashMap::new();
                while let Ok(cmd) = rx.recv() {
                    match cmd {
                        WorkerCmd::Create { cfg, rev5, tx } => {
                            let mut ptr: *mut PolicySession = std::ptr::null_mut();
                            let create = if rev5 { policy_rev5_create } else { policy_create };
                            let rc = unsafe { create(cfg.as_ptr(), cfg.len(), &mut ptr) };
                            if rc == 0 && !ptr.is_null() {
                                let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
                                sessions.insert(id, ptr);
                                let _ = tx.send(Ok(id));
                            } else {
                                let _ = tx.send(Err(FfiError::Malformed(rc)));
                            }
                        }
                        WorkerCmd::Step { id, act, commit, tx } => {
                            let Some(&prior) = sessions.get(&id) else {
                                let _ = tx.send(Err(FfiError::SessionNotFound));
                                continue;
                            };
                            let mut next_ptr: *mut PolicySession = std::ptr::null_mut();
                            let mut reply_ptr: *mut u8 = std::ptr::null_mut();
                            let mut reply_len: usize = 0;
                            let rc = unsafe {
                                policy_step(
                                    prior,
                                    act.as_ptr(),
                                    act.len(),
                                    &mut next_ptr,
                                    &mut reply_ptr,
                                    &mut reply_len,
                                )
                            };
                            if rc != 0 || next_ptr.is_null() || reply_ptr.is_null() {
                                let _ = tx.send(Err(FfiError::Malformed(rc)));
                                continue;
                            }
                            let bytes = unsafe {
                                let slice = std::slice::from_raw_parts(reply_ptr, reply_len);
                                let v = slice.to_vec();
                                policy_bytes_free(reply_ptr);
                                v
                            };
                            if commit {
                                if let Some(old) = sessions.insert(id, next_ptr) {
                                    unsafe { policy_session_free(old) };
                                }
                            } else {
                                // O(1) persistent rollback: discard speculative next state, keep prior untouched.
                                unsafe { policy_session_free(next_ptr) };
                            }
                            let _ = tx.send(decode_step_reply(&bytes));
                        }
                        WorkerCmd::Rev5Step { id, act, commit, tx } => {
                            let Some(&prior) = sessions.get(&id) else {
                                let _ = tx.send(Err(FfiError::SessionNotFound));
                                continue;
                            };
                            let result = rev5::invoke(prior, &act, commit).map(|(reply, next)| {
                                if let Some(next) = next {
                                    sessions.insert(id, next);
                                }
                                reply
                            });
                            let _ = tx.send(result);
                        }
                        WorkerCmd::Summary { id, now, tx } => {
                            let Some(&ptr) = sessions.get(&id) else {
                                let _ = tx.send(Err(FfiError::SessionNotFound));
                                continue;
                            };
                            let mut reply_ptr: *mut u8 = std::ptr::null_mut();
                            let mut reply_len: usize = 0;
                            let rc = unsafe { policy_summary(ptr, now, &mut reply_ptr, &mut reply_len) };
                            if rc != 0 || reply_ptr.is_null() {
                                let _ = tx.send(Err(FfiError::Malformed(rc)));
                                continue;
                            }
                            let bytes = unsafe {
                                let slice = std::slice::from_raw_parts(reply_ptr, reply_len);
                                let v = slice.to_vec();
                                policy_bytes_free(reply_ptr);
                                v
                            };
                            let _ = tx.send(decode_summary(&bytes));
                        }
                        WorkerCmd::Dust { script, tx } => {
                            let thr = unsafe { policy_dust_threshold(script.as_ptr(), script.len()) };
                            let _ = tx.send(thr);
                        }
                        WorkerCmd::Bip143 { req, tx } => {
                            let mut digest = [0u8; 32];
                            let rc = unsafe {
                                policy_bip143_digest(req.as_ptr(), req.len(), digest.as_mut_ptr())
                            };
                            if rc == 0 {
                                let _ = tx.send(Ok(digest));
                            } else {
                                let _ = tx.send(Err(FfiError::Malformed(rc)));
                            }
                        }
                        WorkerCmd::ApplyCarrier {
                            id,
                            tag,
                            cutoff_at,
                            tx,
                        } => {
                            let res = match sessions.get(&id).copied() {
                                None => Err(FfiError::SessionNotFound),
                                Some(prior) => {
                                    let mut next: *mut PolicySession = std::ptr::null_mut();
                                    let rc = unsafe {
                                        policy_apply_carrier(prior, tag, cutoff_at, &mut next)
                                    };
                                    if rc != 0 || next.is_null() {
                                        Err(FfiError::Malformed(rc))
                                    } else {
                                        unsafe { policy_session_free(prior) };
                                        sessions.insert(id, next);
                                        Ok(())
                                    }
                                }
                            };
                            let _ = tx.send(res);
                        }
                        WorkerCmd::RecoveryLock {
                            csv_blocks,
                            n_sequence,
                            tx,
                        } => {
                            let ok = unsafe { policy_recovery_lock_ok(csv_blocks, n_sequence) } != 0;
                            let _ = tx.send(ok);
                        }
                        WorkerCmd::Freeze { id, req, tx } => {
                            let Some(&prior) = sessions.get(&id) else {
                                let _ = tx.send(Err(FfiError::SessionNotFound));
                                continue;
                            };
                            let mut next_ptr: *mut PolicySession = std::ptr::null_mut();
                            let mut reply_ptr: *mut u8 = std::ptr::null_mut();
                            let mut reply_len: usize = 0;
                            let rc = unsafe {
                                policy_freeze(
                                    prior,
                                    req.as_ptr(),
                                    req.len(),
                                    &mut next_ptr,
                                    &mut reply_ptr,
                                    &mut reply_len,
                                )
                            };
                            if rc != 0 || next_ptr.is_null() || reply_ptr.is_null() {
                                let _ = tx.send(Err(FfiError::Malformed(rc)));
                                continue;
                            }
                            let bytes = unsafe {
                                let v = std::slice::from_raw_parts(reply_ptr, reply_len).to_vec();
                                policy_bytes_free(reply_ptr);
                                v
                            };
                            if let Some(old) = sessions.insert(id, next_ptr) {
                                unsafe { policy_session_free(old) };
                            }
                            let _ = tx.send(decode_step_reply(&bytes));
                        }
                        WorkerCmd::LockdownEscape { id, req, tx } => {
                            let Some(&prior) = sessions.get(&id) else {
                                let _ = tx.send(Err(FfiError::SessionNotFound));
                                continue;
                            };
                            let mut next_ptr: *mut PolicySession = std::ptr::null_mut();
                            let mut reply_ptr: *mut u8 = std::ptr::null_mut();
                            let mut reply_len: usize = 0;
                            let rc = unsafe {
                                policy_lockdown_escape(
                                    prior,
                                    req.as_ptr(),
                                    req.len(),
                                    &mut next_ptr,
                                    &mut reply_ptr,
                                    &mut reply_len,
                                )
                            };
                            if rc != 0 || next_ptr.is_null() || reply_ptr.is_null() {
                                let _ = tx.send(Err(FfiError::Malformed(rc)));
                                continue;
                            }
                            let bytes = unsafe {
                                let v = std::slice::from_raw_parts(reply_ptr, reply_len).to_vec();
                                policy_bytes_free(reply_ptr);
                                v
                            };
                            if let Some(old) = sessions.insert(id, next_ptr) {
                                unsafe { policy_session_free(old) };
                            }
                            let _ = tx.send(decode_step_reply(&bytes));
                        }
                        WorkerCmd::DropSession { id } => {
                            if let Some(old) = sessions.remove(&id) {
                                unsafe { policy_session_free(old) };
                            }
                        }
                    }
                }
            })
            .expect("spawn Lean owner thread");
        init_rx.recv().unwrap()?;
        Ok(Runtime { tx })
    });
    res.as_ref().map_err(|e| e.clone())
}

/// Thread-safe handle to one persistent verified Lean `NodeState`.
pub struct PolicyEngine {
    id: u64,
}

impl PolicyEngine {
    pub fn new(config: PolicyConfig) -> Result<Self, FfiError> {
        let rt = runtime()?;
        let (tx, rx) = mpsc::sync_channel(1);
        rt.tx
            .send(WorkerCmd::Create {
                cfg: config.encode(),
                rev5: false,
                tx,
            })
            .map_err(|_| FfiError::InitFailed(99))?;
        let id = rx.recv().map_err(|_| FfiError::InitFailed(99))??;
        Ok(Self { id })
    }

    pub fn step(&self, action: &Action) -> Result<StepReply, FfiError> {
        self.run_step(action, true)
    }

    /// O(1) speculative dry-run: evaluates `action` without mutating committed Lean state.
    pub fn speculative_step(&self, action: &Action) -> Result<StepReply, FfiError> {
        self.run_step(action, false)
    }

    fn run_step(&self, action: &Action, commit: bool) -> Result<StepReply, FfiError> {
        let rt = runtime()?;
        let (tx, rx) = mpsc::sync_channel(1);
        rt.tx
            .send(WorkerCmd::Step {
                id: self.id,
                act: encode_action(action),
                commit,
                tx,
            })
            .map_err(|_| FfiError::InitFailed(99))?;
        rx.recv().map_err(|_| FfiError::InitFailed(99))?
    }

    /// Apply an authenticated peer Carrier transition directly inside verified Lean PolicyCore:
    /// tag 0 = Heartbeat, tag 1 = DuressArm(cutoff_at), tag 2 = Lockdown.
    pub fn apply_carrier(&self, tag: u8, cutoff_at: u64) -> Result<(), FfiError> {
        let rt = runtime()?;
        let (tx, rx) = mpsc::sync_channel(1);
        rt.tx
            .send(WorkerCmd::ApplyCarrier {
                id: self.id,
                tag,
                cutoff_at,
                tx,
            })
            .map_err(|_| FfiError::InitFailed(99))?;
        rx.recv().map_err(|_| FfiError::InitFailed(99))?
    }

    /// Cancel a held pending spend directly inside verified Lean `PolicyCore.stepFreeze`
    /// (preserving Law 1 pre-horizon SILENCE and Law 4 budget non-refund).
    pub fn freeze(&self, txid: &[u8], verdict: PinVerdict, now: u64) -> Result<StepReply, FfiError> {
        let rt = runtime()?;
        let mut req = Vec::new();
        push_var_bytes(&mut req, txid);
        req.push(verdict.to_code());
        req.extend_from_slice(&now.to_le_bytes());
        let (tx, rx) = mpsc::sync_channel(1);
        rt.tx
            .send(WorkerCmd::Freeze {
                id: self.id,
                req,
                tx,
            })
            .map_err(|_| FfiError::InitFailed(99))?;
        rx.recv().map_err(|_| FfiError::InitFailed(99))?
    }

    /// Evaluate a post-horizon Lockdown Escape request directly inside verified Lean
    /// `PolicyCore.stepLockdownEscape` (authorizing ONLY outputs to `escape_script`).
    pub fn lockdown_escape(
        &self,
        escape_script: &[u8],
        txid: &[u8],
        outputs: &[TxOut],
        fee: u64,
        now: u64,
    ) -> Result<StepReply, FfiError> {
        let rt = runtime()?;
        let mut req = Vec::new();
        push_var_bytes(&mut req, escape_script);
        push_var_bytes(&mut req, txid);
        req.extend_from_slice(&fee.to_le_bytes());
        req.extend_from_slice(&now.to_le_bytes());
        push_compact_size(&mut req, outputs.len() as u64);
        for o in outputs {
            req.extend_from_slice(&o.amount.to_le_bytes());
            push_var_bytes(&mut req, &o.script_pubkey);
        }
        let (tx, rx) = mpsc::sync_channel(1);
        rt.tx
            .send(WorkerCmd::LockdownEscape {
                id: self.id,
                req,
                tx,
            })
            .map_err(|_| FfiError::InitFailed(99))?;
        rx.recv().map_err(|_| FfiError::InitFailed(99))?
    }

    pub fn summary(&self, now: u64) -> Result<StateSummary, FfiError> {
        let rt = runtime()?;
        let (tx, rx) = mpsc::sync_channel(1);
        rt.tx
            .send(WorkerCmd::Summary {
                id: self.id,
                now,
                tx,
            })
            .map_err(|_| FfiError::InitFailed(99))?;
        rx.recv().map_err(|_| FfiError::InitFailed(99))?
    }
}

impl Drop for PolicyEngine {
    fn drop(&mut self) {
        if let Ok(rt) = runtime() {
            let _ = rt.tx.send(WorkerCmd::DropSession { id: self.id });
        }
    }
}

/// Verified Bitcoin Core script-specific dust threshold (CHN-19) computed by Lean `BtcCodec`.
pub fn dust_threshold(script_pubkey: &[u8]) -> Result<u64, FfiError> {
    let rt = runtime()?;
    let (tx, rx) = mpsc::sync_channel(1);
    rt.tx
        .send(WorkerCmd::Dust {
            script: script_pubkey.to_vec(),
            tx,
        })
        .map_err(|_| FfiError::InitFailed(99))?;
    rx.recv().map_err(|_| FfiError::InitFailed(99))
}

/// Verified concrete BIP-143 sighash digest computed by Lean `BtcCodec`.
pub fn bip143_digest(
    raw_tx: &[u8],
    input_idx: u32,
    script_code: &[u8],
    amount: u64,
    hash_type: u32,
) -> Result<[u8; 32], FfiError> {
    let rt = runtime()?;
    let mut req = Vec::new();
    push_var_bytes(&mut req, raw_tx);
    req.extend_from_slice(&input_idx.to_le_bytes());
    push_var_bytes(&mut req, script_code);
    req.extend_from_slice(&amount.to_le_bytes());
    req.extend_from_slice(&hash_type.to_le_bytes());
    let (tx, rx) = mpsc::sync_channel(1);
    rt.tx
        .send(WorkerCmd::Bip143 { req, tx })
        .map_err(|_| FfiError::InitFailed(99))?;
    rx.recv().map_err(|_| FfiError::InitFailed(99))?
}

/// Verified BIP-68 CSV recovery `nSequence` check executed directly by Lean `PolicyCore`.
pub fn recovery_sequence_matches_lock(csv_blocks: u32, n_sequence: u32) -> Result<bool, FfiError> {
    let rt = runtime()?;
    let (tx, rx) = mpsc::sync_channel(1);
    rt.tx
        .send(WorkerCmd::RecoveryLock {
            csv_blocks,
            n_sequence,
            tx,
        })
        .map_err(|_| FfiError::InitFailed(99))?;
    rx.recv().map_err(|_| FfiError::InitFailed(99))
}

pub mod rev5;
