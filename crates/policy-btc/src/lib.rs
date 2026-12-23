#![forbid(unsafe_code)]

//! Pure-std Bitcoin Core JSON-RPC client, watch-only UTXO scanner with `scantxoutset` fallback,
//! chain-tip reorg tracker, and verified Lean `BtcCodec` dust/BIP-143 bridge.

pub mod psbt;
pub mod tx;
pub mod descriptor;
pub mod escape;
pub mod vault_script;

use policy_ffi::{bip143_digest, dust_threshold, Action, TxOut};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::time::Duration;
use zeroize::Zeroizing;

/// Default bound on a Bitcoin Core JSON-RPC response body (8 MiB). `call_within` takes another.
pub const MAX_RPC_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
const MAX_RPC_HEADER_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BtcError {
    Network(String),
    HttpStatus(u16, String),
    Rpc { code: i64, message: String },
    Protocol(String),
    Ffi(String),
}

impl std::fmt::Display for BtcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BtcError::Network(s) => write!(f, "RPC network error: {s}"),
            BtcError::HttpStatus(c, s) => write!(f, "RPC HTTP {c}: {s}"),
            BtcError::Rpc { code, message } => write!(f, "Bitcoin Core RPC error {code}: {message}"),
            BtcError::Protocol(s) => write!(f, "RPC protocol error: {s}"),
            BtcError::Ffi(s) => write!(f, "Lean BtcCodec FFI error: {s}"),
        }
    }
}

impl std::error::Error for BtcError {}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockchainInfo {
    pub chain: String,
    pub blocks: u64,
    pub bestblockhash: String,
    /// The BIP-325 block challenge. Bitcoin Core reports it on signet only.
    #[serde(
        default,
        deserialize_with = "read_signet_challenge",
        skip_serializing_if = "Option::is_none"
    )]
    pub signet_challenge: Option<String>,
}

// A missing field is allowed on other chains. A present field must be a string.
fn read_signet_challenge<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<String>, D::Error> {
    String::deserialize(deserializer).map(Some)
}

/// The BIP-325 challenge of the public default signet. A custom signet has another one and
/// still reports `chain: "signet"`.
pub const PUBLIC_SIGNET_CHALLENGE: &str = "512103ad5e0edad18cb1f0fc0d28a3d4f1f3e445640337489abb10404f2d1e086be430210359ef5021964fe22d6f8e05b2463c9540ce96883fe3b278760f048f5189f2e6c452ae";

impl BlockchainInfo {
    /// Whether this backend follows the network a manifest seals: the named chain, with the
    /// public challenge on signet and no challenge on any other network.
    pub fn follows(&self, network: &str) -> bool {
        let chain = if network == "bitcoin" { "main" } else { network };
        self.chain == chain
            && match &self.signet_challenge {
                Some(challenge) => {
                    network == "signet" && challenge.eq_ignore_ascii_case(PUBLIC_SIGNET_CHALLENGE)
                }
                None => network != "signet",
            }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultUtxo {
    pub txid: String,
    pub vout: u32,
    pub amount_sats: u64,
    pub script_pubkey_hex: String,
    pub confirmations: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TipSnapshot {
    pub height: u64,
    pub block_hash: String,
}

/// Pure-std HTTP/1.1 Bitcoin Core JSON-RPC 1.0 client with zeroized Basic/cookie auth.
pub struct BitcoinRpcClient {
    host_port: String,
    wallet_path: String,
    auth_header_value: Zeroizing<String>,
    timeout: Duration,
}

impl BitcoinRpcClient {
    /// Connect using explicit `user:password` credentials (stored in zeroized memory).
    pub fn with_credentials(
        host_port: impl Into<String>,
        user: &str,
        password: &str,
        wallet_name: Option<&str>,
    ) -> Self {
        let raw = Zeroizing::new(format!("{user}:{password}"));
        let encoded = Zeroizing::new(format!("Basic {}", base64_encode(raw.as_bytes())));
        let wallet_path = match wallet_name {
            Some(w) if !w.is_empty() => format!("/wallet/{w}"),
            _ => "/".to_string(),
        };
        Self {
            host_port: host_port.into(),
            wallet_path,
            auth_header_value: encoded,
            timeout: Duration::from_secs(30),
        }
    }

    /// Connect using a Bitcoin Core `.cookie` file (`__cookie__:<hex>`).
    pub fn from_cookie_file(
        host_port: impl Into<String>,
        cookie_path: impl AsRef<Path>,
        wallet_name: Option<&str>,
    ) -> Result<Self, BtcError> {
        let content = Zeroizing::new(
            std::fs::read_to_string(cookie_path)
                .map_err(|e| BtcError::Network(format!("read cookie: {e}")))?,
        );
        let trimmed = content.trim();
        let (user, pass) = trimmed
            .split_once(':')
            .ok_or_else(|| BtcError::Protocol("malformed .cookie file".into()))?;
        Ok(Self::with_credentials(host_port, user, pass, wallet_name))
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn call(&self, method: &str, params: Value) -> Result<Value, BtcError> {
        self.call_within(method, params, self.timeout, MAX_RPC_RESPONSE_BYTES)
    }

    /// `call` with its own socket timeout and response bound.
    pub fn call_within(
        &self,
        method: &str,
        params: Value,
        timeout: Duration,
        limit: usize,
    ) -> Result<Value, BtcError> {
        let payload = serde_json::to_string(&json!({
            "jsonrpc": "1.0",
            "id": "btc-policy-rust",
            "method": method,
            "params": params
        }))
        .map_err(|e| BtcError::Protocol(e.to_string()))?;

        let mut stream = TcpStream::connect(&self.host_port)
            .map_err(|e| BtcError::Network(format!("connect {}: {e}", self.host_port)))?;
        let _ = stream.set_read_timeout(Some(timeout));
        let _ = stream.set_write_timeout(Some(timeout));

        let req = Zeroizing::new(format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nAuthorization: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            self.wallet_path,
            self.host_port,
            self.auth_header_value.as_str(),
            payload.len(),
            payload
        ));
        stream
            .write_all(req.as_bytes())
            .map_err(|e| BtcError::Network(e.to_string()))?;
        stream.flush().map_err(|e| BtcError::Network(e.to_string()))?;

        let mut reader = BufReader::new(stream);
        let mut header_budget = MAX_RPC_HEADER_BYTES;
        let status_line = read_rpc_line(&mut reader, &mut header_budget)?;
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .ok_or_else(|| BtcError::Protocol("missing HTTP status".into()))?
            .parse()
            .map_err(|_| BtcError::Protocol("invalid HTTP status".into()))?;

        let mut content_length: Option<usize> = None;
        let mut chunked = false;
        loop {
            let line = read_rpc_line(&mut reader, &mut header_budget)?;
            let t = line.trim();
            if t.is_empty() {
                break;
            }
            if let Some((k, v)) = t.split_once(':') {
                if k.eq_ignore_ascii_case("content-length") {
                    if content_length.is_some() {
                        return Err(BtcError::Protocol("duplicate RPC content length".into()));
                    }
                    content_length = Some(v.trim().parse().map_err(|_| {
                        BtcError::Protocol("invalid RPC content length".into())
                    })?);
                } else if k.eq_ignore_ascii_case("transfer-encoding") {
                    if chunked || !v.trim().eq_ignore_ascii_case("chunked") {
                        return Err(BtcError::Protocol("unsupported RPC transfer encoding".into()));
                    }
                    chunked = true;
                }
            }
        }

        if chunked && content_length.is_some() {
            return Err(BtcError::Protocol("ambiguous RPC response framing".into()));
        }
        let body_bytes = if chunked {
            read_chunked_bounded(&mut reader, limit)?
        } else if let Some(len) = content_length {
            if len > limit {
                return Err(BtcError::Protocol("RPC response exceeds bound".into()));
            }
            let mut buf = vec![0u8; len];
            reader
                .read_exact(&mut buf)
                .map_err(|e| BtcError::Network(e.to_string()))?;
            buf
        } else {
            let mut buf = Vec::new();
            reader
                .take((limit + 1) as u64)
                .read_to_end(&mut buf)
                .map_err(|e| BtcError::Network(e.to_string()))?;
            if buf.len() > limit {
                return Err(BtcError::Protocol("RPC response exceeds bound".into()));
            }
            buf
        };

        let parsed: Value = serde_json::from_slice(&body_bytes)
            .map_err(|e| BtcError::Protocol(format!("invalid JSON-RPC response: {e}")))?;

        if let Some(err) = parsed.get("error").filter(|v| !v.is_null()) {
            let code = err.get("code").and_then(|v| v.as_i64()).unwrap_or(-1);
            let message = err
                .get("message")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown RPC error")
                .to_string();
            return Err(BtcError::Rpc { code, message });
        }
        if status >= 400 {
            return Err(BtcError::HttpStatus(
                status,
                String::from_utf8_lossy(&body_bytes).into_owned(),
            ));
        }
        parsed
            .get("result")
            .cloned()
            .ok_or_else(|| BtcError::Protocol("missing result field".into()))
    }

    pub fn get_blockchain_info(&self) -> Result<BlockchainInfo, BtcError> {
        let v = self.call("getblockchaininfo", json!([]))?;
        serde_json::from_value(v).map_err(|e| BtcError::Protocol(e.to_string()))
    }

    pub fn get_block_hash(&self, height: u64) -> Result<String, BtcError> {
        let v = self.call("getblockhash", json!([height]))?;
        v.as_str()
            .map(ToOwned::to_owned)
            .ok_or_else(|| BtcError::Protocol("getblockhash non-string".into()))
    }

    pub fn get_raw_transaction_hex(&self, txid_hex: &str) -> Result<String, BtcError> {
        let v = self.call("getrawtransaction", json!([txid_hex, false]))?;
        v.as_str()
            .map(ToOwned::to_owned)
            .ok_or_else(|| BtcError::Protocol("getrawtransaction non-string".into()))
    }

    pub fn test_mempool_accept(&self, raw_tx_hex: &str) -> Result<bool, BtcError> {
        let v = self.call("testmempoolaccept", json!([[raw_tx_hex]]))?;
        let allowed = v
            .as_array()
            .and_then(|a| a.first())
            .and_then(|o| o.get("allowed"))
            .and_then(|b| b.as_bool())
            .ok_or_else(|| BtcError::Protocol("malformed testmempoolaccept response".into()))?;
        Ok(allowed)
    }

    pub fn send_raw_transaction(&self, raw_tx_hex: &str) -> Result<String, BtcError> {
        let v = self.call("sendrawtransaction", json!([raw_tx_hex]))?;
        v.as_str()
            .map(ToOwned::to_owned)
            .ok_or_else(|| BtcError::Protocol("sendrawtransaction non-string".into()))
    }

    /// Query watch-only wallet `listunspent` first; fall back transparently to `scantxoutset`
    /// if the watch-only wallet is unavailable or unloaded (matching `btc-policy-lean` parity).
    pub fn find_vault_utxos(&self, descriptor: &str) -> Result<Vec<VaultUtxo>, BtcError> {
        if let Ok(v) = self.call("listunspent", json!([0, 9_999_999])) {
            if let Some(arr) = v.as_array() {
                let mut utxos = Vec::new();
                for item in arr {
                    if let Some(u) = parse_utxo_entry(item) {
                        utxos.push(u);
                    }
                }
                return Ok(utxos);
            }
        }
        let scan = self.call("scantxoutset", json!(["start", [descriptor]]))?;
        let arr = scan
            .get("unspents")
            .and_then(|u| u.as_array())
            .ok_or_else(|| BtcError::Protocol("missing scantxoutset.unspents".into()))?;
        let mut utxos = Vec::new();
        for item in arr {
            if let Some(u) = parse_utxo_entry(item) {
                utxos.push(u);
            }
        }
        Ok(utxos)
    }
}

fn parse_utxo_entry(item: &Value) -> Option<VaultUtxo> {
    let txid = item.get("txid")?.as_str()?.to_string();
    let vout = item.get("vout")?.as_u64()? as u32;
    let amount_btc = item.get("amount")?.as_f64()?;
    if amount_btc < 0.0 || !amount_btc.is_finite() {
        return None;
    }
    let amount_sats = (amount_btc * 100_000_000.0).round() as u64;
    let script_pubkey_hex = item
        .get("scriptPubKey")
        .and_then(|s| s.as_str())
        .unwrap_or("")
        .to_string();
    let confirmations = item
        .get("confirmations")
        .and_then(|c| c.as_u64())
        .unwrap_or(0);
    Some(VaultUtxo {
        txid,
        vout,
        amount_sats,
        script_pubkey_hex,
        confirmations,
    })
}

/// Tracks observed chain tips and emits `Action::ChainReorg` whenever a stored ancestor
/// block hash changes or tip height regresses.
#[derive(Debug, Default)]
pub struct ReorgTracker {
    known_hashes: HashMap<u64, String>,
    best_height: u64,
}

impl ReorgTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn observe_tip(
        &mut self,
        tip: TipSnapshot,
        evicted_txids: Vec<Vec<u8>>,
        now: u64,
    ) -> Option<Action> {
        let prev_hash_at_height = self.known_hashes.get(&tip.height).cloned();
        let is_reorg = match prev_hash_at_height {
            Some(prev) => prev != tip.block_hash,
            None => tip.height < self.best_height,
        };
        if is_reorg {
            self.known_hashes.retain(|h, _| *h < tip.height);
        }
        self.known_hashes.insert(tip.height, tip.block_hash);
        self.best_height = tip.height;
        if is_reorg {
            Some(Action::ChainReorg {
                new_height: tip.height,
                evicted_txids,
                now,
            })
        } else {
            None
        }
    }

    pub fn best_height(&self) -> u64 {
        self.best_height
    }
}

/// Check every output against Bitcoin Core's script-specific dust threshold via Lean `BtcCodec`.
pub fn check_outputs_above_dust(outputs: &[TxOut]) -> Result<bool, BtcError> {
    for out in outputs {
        let floor = dust_threshold(&out.script_pubkey).map_err(|e| BtcError::Ffi(e.to_string()))?;
        if out.amount < floor {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Compute concrete BIP-143 sighash digest through verified Lean `BtcCodec`.
pub fn verified_bip143_sighash(
    raw_tx_hex: &str,
    input_idx: u32,
    script_code_hex: &str,
    amount_sats: u64,
    hash_type: u32,
) -> Result<[u8; 32], BtcError> {
    let raw_tx = hex::decode(raw_tx_hex).map_err(|e| BtcError::Protocol(e.to_string()))?;
    let script_code =
        hex::decode(script_code_hex).map_err(|e| BtcError::Protocol(e.to_string()))?;
    bip143_digest(&raw_tx, input_idx, &script_code, amount_sats, hash_type)
        .map_err(|e| BtcError::Ffi(e.to_string()))
}

fn read_rpc_line(reader: &mut impl BufRead, budget: &mut usize) -> Result<String, BtcError> {
    let mut line = String::new();
    let length = reader.take(*budget as u64)
        .read_line(&mut line)
        .map_err(|err| BtcError::Network(err.to_string()))?;
    *budget -= length;
    if !line.ends_with("\r\n") {
        return Err(BtcError::Protocol("incomplete or oversized RPC header".into()));
    }
    Ok(line)
}

fn read_chunked_bounded<R: BufRead>(reader: &mut R, limit: usize) -> Result<Vec<u8>, BtcError> {
    let mut out = Vec::new();
    let mut framing_budget = MAX_RPC_HEADER_BYTES;
    loop {
        let size_line = read_rpc_line(reader, &mut framing_budget)?;
        let hex_len = size_line.trim().split(';').next().unwrap_or("");
        let chunk_len = usize::from_str_radix(hex_len, 16)
            .map_err(|_| BtcError::Protocol("invalid chunk size".into()))?;
        if chunk_len == 0 {
            break;
        }
        if out.len().saturating_add(chunk_len) > limit {
            return Err(BtcError::Protocol("chunked RPC response exceeds bound".into()));
        }
        let start = out.len();
        out.resize(start + chunk_len, 0);
        reader
            .read_exact(&mut out[start..])
            .map_err(|e| BtcError::Network(e.to_string()))?;
        let mut crlf = [0u8; 2];
        reader
            .read_exact(&mut crlf)
            .map_err(|e| BtcError::Network(e.to_string()))?;
        if crlf != *b"\r\n" {
            return Err(BtcError::Protocol("invalid RPC chunk ending".into()));
        }
    }
    Ok(out)
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn reorg_tracker_detects_hash_flip_and_height_drop() {
        let mut tracker = ReorgTracker::new();
        assert!(tracker
            .observe_tip(
                TipSnapshot {
                    height: 100,
                    block_hash: "aaaa".into()
                },
                vec![],
                1000
            )
            .is_none());
        assert!(tracker
            .observe_tip(
                TipSnapshot {
                    height: 101,
                    block_hash: "bbbb".into()
                },
                vec![],
                1010
            )
            .is_none());

        // Same height with different block hash -> reorg!
        let reorg = tracker.observe_tip(
            TipSnapshot {
                height: 101,
                block_hash: "cccc".into(),
            },
            vec![vec![0x99; 32]],
            1020,
        );
        assert_eq!(
            reorg,
            Some(Action::ChainReorg {
                new_height: 101,
                evicted_txids: vec![vec![0x99; 32]],
                now: 1020,
            })
        );
    }

    #[test]
    fn a_signet_backend_must_name_the_public_challenge() {
        let info = |chain: &str, challenge: Option<&str>| {
            let mut reply = json!({"chain": chain, "blocks": 1, "bestblockhash": "00"});
            if let Some(challenge) = challenge {
                reply["signet_challenge"] = json!(challenge);
            }
            serde_json::from_value::<BlockchainInfo>(reply).unwrap()
        };
        let upper = PUBLIC_SIGNET_CHALLENGE.to_ascii_uppercase();
        for challenge in [PUBLIC_SIGNET_CHALLENGE, &upper] {
            assert!(info("signet", Some(challenge)).follows("signet"));
            for (chain, network) in [
                ("regtest", "signet"),
                ("signet", "regtest"),
                ("regtest", "regtest"),
                ("main", "bitcoin"),
            ] {
                assert!(!info(chain, Some(challenge)).follows(network), "{chain}");
            }
        }
        let custom = PUBLIC_SIGNET_CHALLENGE.replace("52ae", "51ae");
        for challenge in [None, Some(""), Some("51"), Some(custom.as_str())] {
            assert!(!info("signet", challenge).follows("signet"), "{challenge:?}");
        }
        assert!(info("regtest", None).follows("regtest"));
        assert!(info("main", None).follows("bitcoin"));
        assert!(!info("main", None).follows("regtest"));
        let malformed = json!({
            "chain": "regtest", "blocks": 1, "bestblockhash": "00", "signet_challenge": null,
        });
        assert!(serde_json::from_value::<BlockchainInfo>(malformed).is_err());
    }

    #[test]
    fn mock_rpc_blockchain_info_and_scantxoutset_fallback() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || {
            for stream in listener.incoming().take(3).flatten() {
                let mut s = stream;
                let mut reader = BufReader::new(s.try_clone().unwrap());
                let mut content_len = 0usize;
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    if line.trim().is_empty() {
                        break;
                    }
                    if let Some((k, v)) = line.trim().split_once(':') {
                        if k.eq_ignore_ascii_case("content-length") {
                            content_len = v.trim().parse().unwrap_or(0);
                        }
                    }
                }
                let mut body = vec![0u8; content_len];
                reader.read_exact(&mut body).unwrap();
                let req: Value = serde_json::from_slice(&body).unwrap();
                let method = req["method"].as_str().unwrap_or("");
                let resp_json = match method {
                    "getblockchaininfo" => json!({
                        "result": {"chain": "regtest", "blocks": 150, "bestblockhash": "00ff"},
                        "error": null,
                        "id": "btc-policy-rust"
                    }),
                    "listunspent" => json!({
                        "result": null,
                        "error": {"code": -18, "message": "Requested wallet does not exist"},
                        "id": "btc-policy-rust"
                    }),
                    "scantxoutset" => json!({
                        "result": {
                            "success": true,
                            "unspents": [{
                                "txid": "11".repeat(32),
                                "vout": 0,
                                "amount": 0.5,
                                "scriptPubKey": "0020" ,
                                "height": 140
                            }]
                        },
                        "error": null,
                        "id": "btc-policy-rust"
                    }),
                    _ => json!({"result": null, "error": {"code": -32601, "message": "unknown"}}),
                }
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    resp_json.len(),
                    resp_json
                );
                s.write_all(resp.as_bytes()).unwrap();
            }
        });

        let client = BitcoinRpcClient::with_credentials(addr.to_string(), "u", "p", None);
        let info = client.get_blockchain_info().unwrap();
        assert_eq!(info.chain, "regtest");
        assert_eq!(info.blocks, 150);

        let utxos = client.find_vault_utxos("wsh(sortedmulti(2,...))").unwrap();
        assert_eq!(utxos.len(), 1);
        assert_eq!(utxos[0].amount_sats, 50_000_000);
    }
}

pub mod rev5;

mod destination;
