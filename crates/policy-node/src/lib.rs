#![forbid(unsafe_code)]

//! Memory-safe Rust guardian HTTP/1.1 node backed directly by the formally verified Lean 4 kernel.

use policy_crypto::{double_sha256, GuardianKey, PinSlots};
use policy_ffi::{
    Action, Effect, PolicyConfig, PolicyEngine, PublicObs, StateSummary, StepReply, TxClass, TxOut,
};
use serde::{Deserialize, Serialize};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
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
pub struct SignedReceipt {
    pub txid_hex: String,
    pub tx_class: TxClass,
    pub hot_charge: u64,
    pub authority_tag_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StepHttpResponse {
    pub obs: PublicObs,
    pub receipts: Vec<SignedReceipt>,
}

pub struct GuardianNode {
    engine: PolicyEngine,
    pins: PinSlots,
    key: GuardianKey,
    events: Mutex<Vec<PublicObs>>,
}

impl GuardianNode {
    pub fn new(config: PolicyConfig, pins: PinSlots, key: GuardianKey) -> Result<Self, String> {
        let engine = PolicyEngine::new(config).map_err(|e| e.to_string())?;
        Ok(Self {
            engine,
            pins,
            key,
            events: Mutex::new(Vec::new()),
        })
    }

    pub fn healthz(&self, now: u64) -> Result<StateSummary, String> {
        self.engine.summary(now).map_err(|e| e.to_string())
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
        // Raw PIN stays strictly in Rust; Lean receives only discrete PinVerdict.
        let verdict = self.pins.evaluate(&pin_bytes);
        let reply = self
            .engine
            .step(&Action::SignRequest {
                txid,
                tx_class: req.tx_class,
                outputs,
                fee: req.fee,
                verdict,
                now: req.now,
            })
            .map_err(|e| e.to_string())?;
        Ok(self.finalize_reply(reply))
    }

    pub fn handle_tick(&self, now: u64) -> Result<StepHttpResponse, String> {
        let reply = self
            .engine
            .step(&Action::Tick { now })
            .map_err(|e| e.to_string())?;
        Ok(self.finalize_reply(reply))
    }

    pub fn handle_reorg(&self, req: &ReorgHttpRequest) -> Result<StepHttpResponse, String> {
        let mut evicted_txids = Vec::with_capacity(req.evicted_txids.len());
        for h in &req.evicted_txids {
            let bytes = hex::decode(h).map_err(|_| "invalid evicted txid hex")?;
            evicted_txids.push(bytes);
        }
        let reply = self
            .engine
            .step(&Action::ChainReorg {
                new_height: req.new_height,
                evicted_txids,
                now: req.now,
            })
            .map_err(|e| e.to_string())?;
        Ok(self.finalize_reply(reply))
    }

    pub fn events(&self) -> Vec<PublicObs> {
        self.events.lock().unwrap().clone()
    }

    fn finalize_reply(&self, reply: StepReply) -> StepHttpResponse {
        self.events.lock().unwrap().push(reply.obs.clone());
        let mut receipts = Vec::new();
        for eff in reply.effects {
            if let Effect::AuthorizeSign {
                txid,
                tx_class,
                hot_charge,
            } = eff
            {
                let digest = double_sha256(&txid);
                let tag = self.key.sign_authority(&txid, &digest);
                receipts.push(SignedReceipt {
                    txid_hex: hex::encode(&txid),
                    tx_class,
                    hot_charge,
                    authority_tag_hex: hex::encode(tag),
                });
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
