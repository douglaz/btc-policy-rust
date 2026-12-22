#![forbid(unsafe_code)]

//! Memory-safe Rust guardian HTTP/1.1 node backed directly by the formally verified Lean 4 kernel,
//! encrypted hash-chained WAL (`policy-wal`), and fixed-size authenticated carrier channel (`policy-fed`).

pub mod config;
pub mod hooks;
pub mod partial_store;
pub mod runtime;

use policy_crypto::{double_sha256, GuardianKey, PinSlots};
use policy_fed::{
    CarrierInbox, CarrierMessage, CarrierSignal, CarrierWire, PeerPsk,
};
use policy_ffi::{
    Action, Effect, PolicyConfig, PolicyEngine, PublicObs, StateSummary, StepReply, TxClass, TxOut,
};
use policy_wal::{EncryptedWal, WalEntry, WalError, WalKey};
use serde::{Deserialize, Serialize};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use zeroize::Zeroizing;

/// API-5 bounded request size (64 KiB max HTTP body).
pub const MAX_BODY_BYTES: usize = 65_536;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutputJson {
    pub amount: u64,
    pub script_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignHttpRequest {
    pub txid_hex: String,
    pub tx_class: TxClass,
    pub outputs: Vec<OutputJson>,
    pub fee: u64,
    pub pin: String,
    pub now: u64,
    #[serde(default)]
    pub sighash_hex: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FreezeHttpRequest {
    pub txid_hex: String,
    pub pin: String,
    pub now: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EscapeHttpRequest {
    pub txid_hex: String,
    pub outputs: Vec<OutputJson>,
    pub fee: u64,
    pub now: u64,
    #[serde(default)]
    pub sighash_hex: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TickHttpRequest {
    pub now: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReorgHttpRequest {
    pub new_height: u64,
    pub evicted_txids: Vec<String>,
    pub now: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CarrierHttpRequest {
    pub wire_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CarrierHttpResponse {
    pub accepted: bool,
    pub ack_wire_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedReceipt {
    pub txid_hex: String,
    pub tx_class: TxClass,
    pub hot_charge: u64,
    pub authority_tag_hex: String,
    pub guardian_pubkey_hex: String,
    pub ecdsa_sig_der_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StepHttpResponse {
    pub obs: PublicObs,
    pub receipts: Vec<SignedReceipt>,
}

pub struct GuardianNode {
    node_id: u32,
    engine: PolicyEngine,
    pins: PinSlots,
    key: GuardianKey,
    wal: Mutex<Option<EncryptedWal>>,
    carrier_inbox: Mutex<CarrierInbox>,
    carrier_ack_psk: PeerPsk,
    carrier_epoch: AtomicU64,
    pending_sighashes: Mutex<std::collections::HashMap<Vec<u8>, [u8; 32]>>,
    escape_script: Mutex<Vec<u8>>,
    allowlist_scripts: Mutex<Vec<Vec<u8>>>,
    partial_store: Mutex<partial_store::PartialStore>,
    hook_dispatcher: Mutex<hooks::HookDispatcher>,
    events: Mutex<Vec<PublicObs>>,
}

impl GuardianNode {
    pub fn new(config: PolicyConfig, pins: PinSlots, key: GuardianKey) -> Result<Self, String> {
        let engine = PolicyEngine::new(config).map_err(|e| e.to_string())?;
        Ok(Self {
            node_id: 0,
            engine,
            pins,
            key,
            wal: Mutex::new(None),
            carrier_inbox: Mutex::new(CarrierInbox::new()),
            carrier_ack_psk: PeerPsk::from_bytes([0u8; 32]),
            carrier_epoch: AtomicU64::new(1),
            pending_sighashes: Mutex::new(std::collections::HashMap::new()),
            escape_script: Mutex::new(Vec::new()),
            allowlist_scripts: Mutex::new(Vec::new()),
            partial_store: Mutex::new(partial_store::PartialStore::new()),
            hook_dispatcher: Mutex::new(hooks::HookDispatcher::disabled(0)),
            events: Mutex::new(Vec::new()),
        })
    }

    /// Open a guardian node backed by an encrypted, hash-chained WAL.
    /// Replays every persisted action deterministically into the Lean kernel on startup.
    pub fn open_with_wal(
        node_id: u32,
        config: PolicyConfig,
        pins: PinSlots,
        key: GuardianKey,
        wal_path: impl AsRef<Path>,
        wal_key: WalKey,
        ack_psk: PeerPsk,
    ) -> Result<Self, String> {
        let engine = PolicyEngine::new(config).map_err(|e| e.to_string())?;
        let (mut wal, entries) =
            EncryptedWal::open(wal_path, wal_key).map_err(|e| e.to_string())?;
        if entries.is_empty() {
            wal.append(&WalEntry::Genesis { policy: config })
                .map_err(|e| e.to_string())?;
        } else {
            match &entries[0] {
                WalEntry::Genesis { policy } if *policy == config => {}
                _ => return Err("WAL genesis policy mismatch".into()),
            }
            for entry in &entries[1..] {
                match entry {
                    WalEntry::Freeze { txid, verdict, now } => {
                        engine.freeze(txid, *verdict, *now).map_err(|e| e.to_string())?;
                    }
                    WalEntry::Carrier { tag, cutoff_at } => {
                        engine
                            .apply_carrier(*tag, *cutoff_at)
                            .map_err(|e| e.to_string())?;
                    }
                    other => {
                        if let Some(act) = other.to_action() {
                            engine.step(&act).map_err(|e| e.to_string())?;
                        }
                    }
                }
            }
        }
        Ok(Self {
            node_id,
            engine,
            pins,
            key,
            wal: Mutex::new(Some(wal)),
            carrier_inbox: Mutex::new(CarrierInbox::new()),
            carrier_ack_psk: ack_psk,
            carrier_epoch: AtomicU64::new(1),
            pending_sighashes: Mutex::new(std::collections::HashMap::new()),
            escape_script: Mutex::new(Vec::new()),
            allowlist_scripts: Mutex::new(Vec::new()),
            partial_store: Mutex::new(partial_store::PartialStore::new()),
            hook_dispatcher: Mutex::new(hooks::HookDispatcher::disabled(0)),
            events: Mutex::new(Vec::new()),
        })
    }

    /// Open with WAL under DUR-9 fail-closed semantics: if WAL integrity verification fails,
    /// latch permanent `Action::Poison` in the Lean kernel instead of silently starting fresh.
    pub fn open_or_poison_on_tamper(
        node_id: u32,
        config: PolicyConfig,
        pins: PinSlots,
        key: GuardianKey,
        wal_path: impl AsRef<Path>,
        wal_key: WalKey,
        ack_psk: PeerPsk,
    ) -> Result<Self, String> {
        match EncryptedWal::open(&wal_path, wal_key) {
            Ok((mut wal, entries)) => {
                let engine = PolicyEngine::new(config).map_err(|e| e.to_string())?;
                if entries.is_empty() {
                    wal.append(&WalEntry::Genesis { policy: config })
                        .map_err(|e| e.to_string())?;
                } else {
                    let genesis_ok = matches!(&entries[0], WalEntry::Genesis { policy } if *policy == config);
                    if !genesis_ok {
                        engine.step(&Action::Poison).map_err(|e| e.to_string())?;
                        return Ok(Self {
                            node_id,
                            engine,
                            pins,
                            key,
                            wal: Mutex::new(None),
                            carrier_inbox: Mutex::new(CarrierInbox::new()),
                            carrier_ack_psk: ack_psk,
                            carrier_epoch: AtomicU64::new(1),
                            pending_sighashes: Mutex::new(std::collections::HashMap::new()),
                            escape_script: Mutex::new(Vec::new()),
                    allowlist_scripts: Mutex::new(Vec::new()),
                    partial_store: Mutex::new(partial_store::PartialStore::new()),
                            allowlist_scripts: Mutex::new(Vec::new()),
                            partial_store: Mutex::new(partial_store::PartialStore::new()),
            allowlist_scripts: Mutex::new(Vec::new()),
            partial_store: Mutex::new(partial_store::PartialStore::new()),
                            escape_script: Mutex::new(Vec::new()),
                    allowlist_scripts: Mutex::new(Vec::new()),
                    partial_store: Mutex::new(partial_store::PartialStore::new()),
                            allowlist_scripts: Mutex::new(Vec::new()),
                            partial_store: Mutex::new(partial_store::PartialStore::new()),
            allowlist_scripts: Mutex::new(Vec::new()),
            partial_store: Mutex::new(partial_store::PartialStore::new()),
                    hook_dispatcher: Mutex::new(hooks::HookDispatcher::disabled(node_id)),
                            events: Mutex::new(Vec::new()),
                        });
                    }
                    for entry in &entries[1..] {
                        match entry {
                            WalEntry::Freeze { txid, verdict, now } => {
                        engine.freeze(txid, *verdict, *now).map_err(|e| e.to_string())?;
                    }
                    WalEntry::Carrier { tag, cutoff_at } => {
                                engine
                                    .apply_carrier(*tag, *cutoff_at)
                                    .map_err(|e| e.to_string())?;
                            }
                            other => {
                                if let Some(act) = other.to_action() {
                                    engine.step(&act).map_err(|e| e.to_string())?;
                                }
                            }
                        }
                    }
                }
                Ok(Self {
                    node_id,
                    engine,
                    pins,
                    key,
                    wal: Mutex::new(Some(wal)),
                    carrier_inbox: Mutex::new(CarrierInbox::new()),
                    carrier_ack_psk: ack_psk,
                    carrier_epoch: AtomicU64::new(1),
                    pending_sighashes: Mutex::new(std::collections::HashMap::new()),
                    escape_script: Mutex::new(Vec::new()),
                    allowlist_scripts: Mutex::new(Vec::new()),
                    partial_store: Mutex::new(partial_store::PartialStore::new()),
            allowlist_scripts: Mutex::new(Vec::new()),
            partial_store: Mutex::new(partial_store::PartialStore::new()),
                    hook_dispatcher: Mutex::new(hooks::HookDispatcher::disabled(node_id)),
                    events: Mutex::new(Vec::new()),
                })
            }
            Err(WalError::CorruptOrTampered(_)) => {
                let engine = PolicyEngine::new(config).map_err(|e| e.to_string())?;
                engine.step(&Action::Poison).map_err(|e| e.to_string())?;
                Ok(Self {
                    node_id,
                    engine,
                    pins,
                    key,
                    wal: Mutex::new(None),
                    carrier_inbox: Mutex::new(CarrierInbox::new()),
                    carrier_ack_psk: ack_psk,
                    carrier_epoch: AtomicU64::new(1),
                    pending_sighashes: Mutex::new(std::collections::HashMap::new()),
                    escape_script: Mutex::new(Vec::new()),
                    allowlist_scripts: Mutex::new(Vec::new()),
                    partial_store: Mutex::new(partial_store::PartialStore::new()),
            allowlist_scripts: Mutex::new(Vec::new()),
            partial_store: Mutex::new(partial_store::PartialStore::new()),
                    hook_dispatcher: Mutex::new(hooks::HookDispatcher::disabled(node_id)),
                    events: Mutex::new(Vec::new()),
                })
            }
            Err(e) => Err(e.to_string()),
        }
    }

    pub fn register_carrier_peer(&self, peer_id: u32, psk: PeerPsk) {
        self.carrier_inbox.lock().unwrap().register_peer(peer_id, psk);
    }

    pub fn healthz(&self, now: u64) -> Result<StateSummary, String> {
        self.engine.summary(now).map_err(|e| e.to_string())
    }

    fn persist_and_step(&self, action: &Action) -> Result<StepReply, String> {
        // Persist to encrypted WAL before committing and releasing any signing authority effects.
        if let Some(wal) = self.wal.lock().unwrap().as_mut() {
            wal.append(&WalEntry::from_action(action))
                .map_err(|e| e.to_string())?;
        }
        self.engine.step(action).map_err(|e| e.to_string())
    }

    pub fn handle_sign(&self, req: &SignHttpRequest) -> Result<StepHttpResponse, String> {
        // API-5 bounded decode before touching state or KDF.
        let pin_bytes = Zeroizing::new(req.pin.as_bytes().to_vec());
        if pin_bytes.is_empty() || pin_bytes.len() > 64 {
            return Err("PIN must be 1..=64 bytes".into());
        }
        let txid = hex::decode(&req.txid_hex).map_err(|_| "invalid txid_hex")?;
        if txid.len() != 32 {
            return Err("txid must be 32 bytes".into());
        }
        let mut outputs = Vec::with_capacity(req.outputs.len());
        for o in &req.outputs {
            let script_pubkey = hex::decode(&o.script_hex).map_err(|_| "invalid script_hex")?;
            outputs.push(TxOut {
                amount: o.amount,
                script_pubkey,
            });
        }
        if req.tx_class == TxClass::Hot {
            let al = self.allowlist_scripts.lock().unwrap();
            if !al.is_empty() && outputs.iter().any(|o| !al.contains(&o.script_pubkey)) {
                self.partial_store.lock().unwrap().note_allowlist_rejection();
                return Err("Hot output destination not in guardian allowlist".into());
            }
        }
        if let Some(ref sh_hex) = req.sighash_hex {
            let sh_bytes = hex::decode(sh_hex).map_err(|_| "invalid sighash_hex")?;
            if sh_bytes.len() != 32 {
                return Err("sighash_hex must be 32 bytes".into());
            }
            let mut sh_arr = [0u8; 32];
            sh_arr.copy_from_slice(&sh_bytes);
            self.partial_store
                .lock()
                .unwrap()
                .check_no_equivocation(&txid, &sh_arr)
                .map_err(|e| e.to_string())?;
            self.pending_sighashes.lock().unwrap().insert(txid.clone(), sh_arr);
        }
        // Raw PIN stays strictly in Rust; Lean receives only discrete PinVerdict.
        let verdict = self.pins.evaluate(&pin_bytes);
        let action = Action::SignRequest {
            txid,
            tx_class: req.tx_class,
            outputs,
            fee: req.fee,
            verdict,
            now: req.now,
        };
        let reply = self.persist_and_step(&action)?;
        Ok(self.finalize_reply(reply))
    }

    pub fn handle_tick(&self, now: u64) -> Result<StepHttpResponse, String> {
        let reply = self.persist_and_step(&Action::Tick { now })?;
        Ok(self.finalize_reply(reply))
    }

    pub fn handle_reorg(&self, req: &ReorgHttpRequest) -> Result<StepHttpResponse, String> {
        let mut evicted_txids = Vec::with_capacity(req.evicted_txids.len());
        for h in &req.evicted_txids {
            let bytes = hex::decode(h).map_err(|_| "invalid evicted txid hex")?;
            evicted_txids.push(bytes);
        }
        let reply = self.persist_and_step(&Action::ChainReorg {
            new_height: req.new_height,
            evicted_txids,
            now: req.now,
        })?;
        Ok(self.finalize_reply(reply))
    }

    pub fn set_allowlist(&self, scripts: Vec<Vec<u8>>) {
        *self.allowlist_scripts.lock().unwrap() = scripts;
    }

    pub fn metrics(&self) -> partial_store::PublicMetrics {
        let ev_count = self.events.lock().unwrap().len();
        self.partial_store.lock().unwrap().metrics(ev_count)
    }

    pub fn set_escape_script(&self, script_pubkey: Vec<u8>) {
        *self.escape_script.lock().unwrap() = script_pubkey;
    }

    /// Cancel a held pending spend during the Hold window via verified Lean `stepFreeze`.
    pub fn handle_freeze(&self, req: &FreezeHttpRequest) -> Result<StepHttpResponse, String> {
        let pin_bytes = Zeroizing::new(req.pin.as_bytes().to_vec());
        if pin_bytes.is_empty() || pin_bytes.len() > 64 {
            return Err("PIN must be 1..=64 bytes".into());
        }
        let txid = hex::decode(&req.txid_hex).map_err(|_| "invalid txid_hex")?;
        if txid.len() != 32 {
            return Err("txid must be 32 bytes".into());
        }
        let verdict = self.pins.evaluate(&pin_bytes);
        if let Some(wal) = self.wal.lock().unwrap().as_mut() {
            wal.append(&WalEntry::Freeze {
                txid: txid.clone(),
                verdict,
                now: req.now,
            })
            .map_err(|e| e.to_string())?;
        }
        let reply = self
            .engine
            .freeze(&txid, verdict, req.now)
            .map_err(|e| e.to_string())?;
        Ok(self.finalize_reply(reply))
    }

    /// Authorize ONLY a committed Escape sweep during Lockdown via verified Lean `stepLockdownEscape`.
    pub fn handle_lockdown_escape(
        &self,
        req: &EscapeHttpRequest,
    ) -> Result<StepHttpResponse, String> {
        let txid = hex::decode(&req.txid_hex).map_err(|_| "invalid txid_hex")?;
        if txid.len() != 32 {
            return Err("txid must be 32 bytes".into());
        }
        if let Some(ref sh_hex) = req.sighash_hex {
            let sh_bytes = hex::decode(sh_hex).map_err(|_| "invalid sighash_hex")?;
            if sh_bytes.len() != 32 {
                return Err("sighash_hex must be 32 bytes".into());
            }
            let mut sh_arr = [0u8; 32];
            sh_arr.copy_from_slice(&sh_bytes);
            self.pending_sighashes.lock().unwrap().insert(txid.clone(), sh_arr);
        }
        let mut outputs = Vec::with_capacity(req.outputs.len());
        for o in &req.outputs {
            let script_pubkey = hex::decode(&o.script_hex).map_err(|_| "invalid script_hex")?;
            outputs.push(TxOut {
                amount: o.amount,
                script_pubkey,
            });
        }
        let esc_script = self.escape_script.lock().unwrap().clone();
        let reply = self
            .engine
            .lockdown_escape(&esc_script, &txid, &outputs, req.fee, req.now)
            .map_err(|e| e.to_string())?;
        Ok(self.finalize_reply(reply))
    }

    pub fn handle_poison(&self) -> Result<StepHttpResponse, String> {
        let reply = self.persist_and_step(&Action::Poison)?;
        Ok(self.finalize_reply(reply))
    }

    /// Authenticate a fixed-size 512-byte peer Carrier frame (NCH-21) and emit a fixed-size
    /// 512-byte authenticated acknowledgement.
    pub fn handle_carrier(&self, req: &CarrierHttpRequest) -> Result<CarrierHttpResponse, String> {
        let wire = CarrierWire::from_hex(&req.wire_hex).map_err(|e| e.to_string())?;
        let msg = self
            .carrier_inbox
            .lock()
            .unwrap()
            .receive(&wire)
            .map_err(|e| e.to_string())?;

        // Apply authenticated peer carrier transition directly inside verified Lean PolicyCore.
        let (tag, cutoff_at) = match msg.signal {
            CarrierSignal::Heartbeat => (0u8, 0u64),
            CarrierSignal::DuressArm { cutoff_at } => (1u8, cutoff_at),
            CarrierSignal::Lockdown => (2u8, 0u64),
        };
        if tag != 0 {
            if let Some(wal) = self.wal.lock().unwrap().as_mut() {
                wal.append(&WalEntry::Carrier { tag, cutoff_at })
                    .map_err(|e| e.to_string())?;
            }
            self.engine
                .apply_carrier(tag, cutoff_at)
                .map_err(|e| e.to_string())?;
        }

        let summary = self.engine.summary(0).map_err(|e| e.to_string())?;
        let ack_signal = if summary.locked_down || summary.poisoned {
            CarrierSignal::Lockdown
        } else {
            CarrierSignal::Heartbeat
        };
        let epoch = self.carrier_epoch.fetch_add(1, Ordering::Relaxed);
        let ack_wire = CarrierWire::encode(
            &CarrierMessage {
                sender_id: self.node_id,
                epoch,
                signal: ack_signal,
            },
            &self.carrier_ack_psk,
        );
        Ok(CarrierHttpResponse {
            accepted: true,
            ack_wire_hex: ack_wire.to_hex(),
        })
    }

    pub fn events(&self) -> Vec<PublicObs> {
        self.events.lock().unwrap().clone()
    }

    pub fn public_key_compressed(&self) -> [u8; 33] {
        self.key.public_key_compressed()
    }

    pub fn set_alert_hook(&self, hook_binary: std::path::PathBuf) {
        *self.hook_dispatcher.lock().unwrap() = hooks::HookDispatcher::new(self.node_id, hook_binary);
    }

    fn finalize_reply(&self, reply: StepReply) -> StepHttpResponse {
        self.events.lock().unwrap().push(reply.obs.clone());
        let mut receipts = Vec::new();
        let pubkey_hex = hex::encode(self.key.public_key_compressed());
        for eff in reply.effects {
            match eff {
                Effect::AuthorizeSign {
                    txid,
                    tx_class,
                    hot_charge,
                } => {
                    let digest = self
                        .pending_sighashes
                        .lock()
                        .unwrap()
                        .remove(&txid)
                        .unwrap_or_else(|| double_sha256(&txid));
                    let tag = self.key.sign_authority(&txid, &digest);
                    let der = self.key.sign_ecdsa_der(&digest).unwrap_or_default();
                    let receipt = SignedReceipt {
                        txid_hex: hex::encode(&txid),
                        tx_class,
                        hot_charge,
                        authority_tag_hex: hex::encode(tag),
                        guardian_pubkey_hex: pubkey_hex.clone(),
                        ecdsa_sig_der_hex: hex::encode(der),
                    };
                    if self
                        .partial_store
                        .lock()
                        .unwrap()
                        .record_released(txid, digest, receipt.clone())
                        .is_ok()
                    {
                        receipts.push(receipt);
                    }
                }
                Effect::EnterLockdown => {
                    let _ = self
                        .hook_dispatcher
                        .lock()
                        .unwrap()
                        .dispatch(hooks::AlertEvent::Lockdown);
                }
            }
        }
        StepHttpResponse {
            obs: reply.obs,
            receipts,
        }
    }
}

pub fn spawn_http_server(
    node: Arc<GuardianNode>,
    bind: &str,
) -> std::io::Result<(SocketAddr, thread::JoinHandle<()>)> {
    let listener = TcpListener::bind(bind)?;
    let addr = listener.local_addr()?;
    let handle = thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let node_ref = Arc::clone(&node);
            let _ = handle_connection(node_ref, stream);
        }
    });
    Ok((addr, handle))
}

fn handle_connection(node: Arc<GuardianNode>, mut stream: TcpStream) -> std::io::Result<()> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut req_line = String::new();
    if reader.read_line(&mut req_line)? == 0 {
        return Ok(());
    }
    let parts: Vec<&str> = req_line.split_whitespace().collect();
    if parts.len() < 2 {
        return write_json(&mut stream, 400, r#"{"error":"bad request line"}"#);
    }
    let (method, path) = (parts[0], parts[1]);
    let mut content_length: usize = 0;
    loop {
        let mut line = String::new();
        reader.read_line(&mut line)?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse().unwrap_or(MAX_BODY_BYTES + 1);
            }
        }
    }
    if content_length > MAX_BODY_BYTES {
        return write_json(&mut stream, 413, r#"{"error":"body too large"}"#);
    }
    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        reader.read_exact(&mut body)?;
    }

    match (method, path) {
        ("GET", "/healthz") => match node.healthz(0) {
            Ok(s) => write_json(&mut stream, 200, &serde_json::to_string(&s).unwrap()),
            Err(e) => write_json(&mut stream, 500, &format!(r#"{{"error":{:?}}}"#, e)),
        },
        ("GET", "/events") => {
            let evs = node.events();
            write_json(&mut stream, 200, &serde_json::to_string(&evs).unwrap())
        }
        ("GET", "/metrics") => {
            let m = node.metrics();
            write_json(&mut stream, 200, &serde_json::to_string(&m).unwrap())
        }
        ("POST", "/sign") => match serde_json::from_slice::<SignHttpRequest>(&body) {
            Ok(req) => match node.handle_sign(&req) {
                Ok(resp) => write_json(&mut stream, 200, &serde_json::to_string(&resp).unwrap()),
                Err(e) => write_json(&mut stream, 400, &format!(r#"{{"error":{:?}}}"#, e)),
            },
            Err(_) => write_json(&mut stream, 400, r#"{"error":"invalid json"}"#),
        },
        ("POST", "/tick") => match serde_json::from_slice::<TickHttpRequest>(&body) {
            Ok(req) => match node.handle_tick(req.now) {
                Ok(resp) => write_json(&mut stream, 200, &serde_json::to_string(&resp).unwrap()),
                Err(e) => write_json(&mut stream, 400, &format!(r#"{{"error":{:?}}}"#, e)),
            },
            Err(_) => write_json(&mut stream, 400, r#"{"error":"invalid json"}"#),
        },
        ("POST", "/reorg") => match serde_json::from_slice::<ReorgHttpRequest>(&body) {
            Ok(req) => match node.handle_reorg(&req) {
                Ok(resp) => write_json(&mut stream, 200, &serde_json::to_string(&resp).unwrap()),
                Err(e) => write_json(&mut stream, 400, &format!(r#"{{"error":{:?}}}"#, e)),
            },
            Err(_) => write_json(&mut stream, 400, r#"{"error":"invalid json"}"#),
        },
        ("POST", "/carrier") => match serde_json::from_slice::<CarrierHttpRequest>(&body) {
            Ok(req) => match node.handle_carrier(&req) {
                Ok(resp) => write_json(&mut stream, 200, &serde_json::to_string(&resp).unwrap()),
                Err(e) => write_json(&mut stream, 400, &format!(r#"{{"error":{:?}}}"#, e)),
            },
            Err(_) => write_json(&mut stream, 400, r#"{"error":"invalid json"}"#),
        },
        ("POST", "/freeze") => match serde_json::from_slice::<FreezeHttpRequest>(&body) {
            Ok(req) => match node.handle_freeze(&req) {
                Ok(resp) => write_json(&mut stream, 200, &serde_json::to_string(&resp).unwrap()),
                Err(e) => write_json(&mut stream, 400, &format!(r#"{{"error":{:?}}}"#, e)),
            },
            Err(_) => write_json(&mut stream, 400, r#"{"error":"invalid json"}"#),
        },
        ("POST", "/escape") => match serde_json::from_slice::<EscapeHttpRequest>(&body) {
            Ok(req) => match node.handle_lockdown_escape(&req) {
                Ok(resp) => write_json(&mut stream, 200, &serde_json::to_string(&resp).unwrap()),
                Err(e) => write_json(&mut stream, 400, &format!(r#"{{"error":{:?}}}"#, e)),
            },
            Err(_) => write_json(&mut stream, 400, r#"{"error":"invalid json"}"#),
        },
        ("POST", "/poison") => match node.handle_poison() {
            Ok(resp) => write_json(&mut stream, 200, &serde_json::to_string(&resp).unwrap()),
            Err(e) => write_json(&mut stream, 400, &format!(r#"{{"error":{:?}}}"#, e)),
        },
        _ => write_json(&mut stream, 404, r#"{"error":"not found"}"#),
    }
}

fn write_json(stream: &mut TcpStream, code: u16, body: &str) -> std::io::Result<()> {
    let reason = match code {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        413 => "Payload Too Large",
        _ => "Internal Server Error",
    };
    let resp = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(resp.as_bytes())?;
    stream.flush()
}
