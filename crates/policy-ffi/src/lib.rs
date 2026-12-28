//! Safe Rust wrapper around the Lean 4 kernel (`PolicyCore` + `BtcCodec`).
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
    fn policy_dust_threshold(script: *const u8, script_len: usize) -> u64;
    fn policy_bip143_digest(req: *const u8, req_len: usize, out_digest: *mut u8) -> u32;
    fn policy_recovery_lock_ok(csv_blocks: u32, n_sequence: u32) -> u8;
    fn policy_session_free(state: *mut PolicySession);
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
#[serde(rename_all = "snake_case")]
pub enum PinVerdict {
    Invalid,
    Normal,
    Duress,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxOut {
    pub amount: u64,
    pub script_pubkey: Vec<u8>,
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

enum WorkerCmd {
    Create {
        cfg: Vec<u8>,
        tx: mpsc::SyncSender<Result<u64, FfiError>>,
    },
    Rev5Step {
        id: u64,
        act: Vec<u8>,
        commit: bool,
        tx: mpsc::SyncSender<Result<rev5::Reply, FfiError>>,
    },
    Dust {
        script: Vec<u8>,
        tx: mpsc::SyncSender<u64>,
    },
    Bip143 {
        req: Vec<u8>,
        tx: mpsc::SyncSender<Result<[u8; 32], FfiError>>,
    },
    RecoveryLock {
        csv_blocks: u32,
        n_sequence: u32,
        tx: mpsc::SyncSender<bool>,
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
                let mut states: HashMap<u64, *mut PolicySession> = HashMap::new();
                while let Ok(cmd) = rx.recv() {
                    match cmd {
                        WorkerCmd::Create { cfg, tx } => {
                            let mut ptr: *mut PolicySession = std::ptr::null_mut();
                            let rc = unsafe { policy_rev5_create(cfg.as_ptr(), cfg.len(), &mut ptr) };
                            if rc == 0 && !ptr.is_null() {
                                let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
                                states.insert(id, ptr);
                                let _ = tx.send(Ok(id));
                            } else {
                                let _ = tx.send(Err(FfiError::Malformed(rc)));
                            }
                        }
                        WorkerCmd::Rev5Step { id, act, commit, tx } => {
                            let Some(&prior) = states.get(&id) else {
                                let _ = tx.send(Err(FfiError::SessionNotFound));
                                continue;
                            };
                            let result = rev5::invoke(prior, &act, commit).map(|(reply, next)| {
                                if let Some(next) = next {
                                    states.insert(id, next);
                                }
                                reply
                            });
                            let _ = tx.send(result);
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
                        WorkerCmd::RecoveryLock {
                            csv_blocks,
                            n_sequence,
                            tx,
                        } => {
                            let ok = unsafe { policy_recovery_lock_ok(csv_blocks, n_sequence) } != 0;
                            let _ = tx.send(ok);
                        }
                        WorkerCmd::DropSession { id } => {
                            if let Some(old) = states.remove(&id) {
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

/// Verified Bitcoin Core script-specific dust threshold (CHN-19) computed by Lean `BtcCodec`.
pub fn dust_threshold(script_pubkey: &[u8]) -> Result<u64, FfiError> {
    // `POLICY_MAX_FRAME`: the bridge answers a longer script with a threshold of zero.
    if script_pubkey.len() > 131_072 {
        return Err(FfiError::WireDecode("oversized script"));
    }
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
