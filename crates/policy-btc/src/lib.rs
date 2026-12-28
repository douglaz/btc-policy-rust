#![forbid(unsafe_code)]

//! Pure-std Bitcoin Core JSON-RPC client, supervised full UTXO-set scan with the readers built on
//! it, chain-tip reorg tracker, and verified Lean `BtcCodec` dust/BIP-143 bridge.

pub mod chain;
pub mod inventory;
pub mod psbt;
pub mod scan;
#[cfg(test)]
mod scripted;
pub mod tx;
pub mod descriptor;
pub mod escape;
pub mod vault_script;
pub mod wallet;

use policy_ffi::{bip143_digest, dust_threshold, Action, TxOut};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, TcpStream, ToSocketAddrs};
use std::path::Path;
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

/// Default bound on a Bitcoin Core JSON-RPC response body (8 MiB). `call_bounded` takes another.
pub const MAX_RPC_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
pub(crate) const OPERATOR_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
/// The one deadline of a quick call, from before connect to the complete reply (`WTC-4`).
pub const QUICK_CALL: Duration = Duration::from_secs(60);
const MAX_RPC_HEADER_BYTES: usize = 16 * 1024;
/// What `call_trimmed` keeps of a string: more than a vault script or a hash needs in hex.
const TRIMMED: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BtcError {
    Network(String),
    HttpStatus(u16, String),
    /// An ambiguous reply with no usable body, preserving its status if the status line survived.
    Framing {
        status: Option<u16>,
        reason: &'static str,
    },
    Rpc {
        code: i64,
        message: String,
    },
    Protocol(String),
    Ffi(String),
}

impl BtcError {
    /// The backend gave no answer: the deadline passed, the connection was lost, or it can serve
    /// no call at the moment. In Core that is error -28 while it starts and HTTP 503 while its
    /// work queue is full. Such a call proves nothing and may be repeated (`OPR-82`).
    pub fn unanswered(&self) -> bool {
        matches!(
            self,
            Self::Network(_) | Self::HttpStatus(503, _) | Self::Rpc { code: -28, .. }
        )
    }
}

impl std::fmt::Display for BtcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BtcError::Network(s) => write!(f, "RPC network error: {s}"),
            BtcError::HttpStatus(c, s) => write!(f, "RPC HTTP {c}: {s}"),
            BtcError::Framing {
                status: Some(code),
                reason,
            } => write!(f, "RPC HTTP {code}: {reason}"),
            BtcError::Framing {
                status: None,
                reason,
            } => write!(f, "RPC response: {reason}"),
            BtcError::Rpc { code, message } => {
                write!(f, "Bitcoin Core RPC error {code}: {message}")
            }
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
    pub initialblockdownload: bool,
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TipSnapshot {
    pub height: u64,
    pub block_hash: String,
}

/// A socket whose every operation is limited to what is left until one deadline, if it has one.
struct Timed {
    stream: TcpStream,
    deadline: Option<Instant>,
}

impl Timed {
    fn left(&self) -> std::io::Result<Option<Duration>> {
        self.deadline.map(time_left).transpose()
    }
}

fn time_left(deadline: Instant) -> std::io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|left| !left.is_zero())
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::TimedOut, "deadline passed"))
}

impl Read for Timed {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        self.stream.set_read_timeout(self.left()?)?;
        self.stream.read(buffer)
    }
}

impl Write for Timed {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.stream.set_write_timeout(self.left()?)?;
        self.stream.write(bytes)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.stream.flush()
    }
}

enum Socket {
    Connecting,
    Open(TcpStream),
    Closed,
}

/// A call on its own connection. Dropping it closes the connection, which cancels nothing in
/// the backend.
pub struct LongCall {
    socket: Arc<Mutex<Socket>>,
    reply: mpsc::Receiver<Result<Value, BtcError>>,
}

impl scan::Pending for LongCall {
    fn poll(&mut self) -> Option<Result<Value, BtcError>> {
        match self.reply.try_recv() {
            Ok(reply) => Some(reply),
            Err(mpsc::TryRecvError::Empty) => None,
            Err(mpsc::TryRecvError::Disconnected) => Some(Err(BtcError::Network(
                "the call ended without a reply".into(),
            ))),
        }
    }
}

impl Drop for LongCall {
    fn drop(&mut self) {
        let mut slot = self.socket.lock().expect("long call socket");
        if let Socket::Open(stream) = std::mem::replace(&mut *slot, Socket::Closed) {
            let _ = stream.shutdown(Shutdown::Both);
        }
    }
}

/// Pure-std HTTP/1.1 Bitcoin Core JSON-RPC 1.0 client with zeroized Basic/cookie auth.
#[derive(Clone)]
pub struct BitcoinRpcClient {
    host_port: String,
    wallet_path: String,
    auth_header_value: Zeroizing<String>,
    timeout: Duration,
    operator_framing: bool,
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
            timeout: QUICK_CALL,
            operator_framing: false,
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

    /// The same backend at the endpoint of one of its wallets.
    pub(crate) fn at_wallet(&self, name: &str) -> Self {
        Self {
            wallet_path: format!("/wallet/{name}"),
            ..self.clone()
        }
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Require the Operator backend's raw-wire cap and end-of-stream framing (OPR-50).
    pub fn for_operator(mut self) -> Self {
        self.operator_framing = true;
        self
    }

    pub(crate) fn response_limit(&self) -> usize {
        if self.operator_framing {
            OPERATOR_RESPONSE_BYTES
        } else {
            MAX_RPC_RESPONSE_BYTES
        }
    }

    pub fn call(&self, method: &str, params: Value) -> Result<Value, BtcError> {
        self.call_bounded(method, params, self.response_limit())
    }

    /// Run named calls on one connection, matching replies by id even if reordered.
    pub fn call_batch(
        &self,
        calls: &[(&str, Value)],
    ) -> Result<Vec<Result<Value, BtcError>>, BtcError> {
        if calls.is_empty() {
            return Ok(vec![]);
        }
        if self.operator_framing {
            return Err(BtcError::Protocol(
                "batch requires guardian RPC framing".into(),
            ));
        }
        let requests: Vec<_> = calls.iter().enumerate().map(|(id, (method, params))| {
            json!({"jsonrpc": "1.0", "id": id, "method": method, "params": params})
        }).collect();
        let reply = self.exchange_payload(
            self.connect()?,
            Value::Array(requests),
            self.response_limit(),
            true,
            false,
        )?;
        let invalid = || BtcError::Protocol("invalid or incomplete RPC batch".into());
        let Value::Array(rows) = reply else {
            return Err(invalid());
        };
        let mut results: Vec<_> = (0..calls.len()).map(|_| None).collect();
        for row in rows {
            let id = row["id"].as_u64().and_then(|id| usize::try_from(id).ok());
            let at = id.and_then(|id| results.get_mut(id)).ok_or_else(invalid)?;
            if at.is_some() {
                return Err(invalid());
            }
            *at = Some(rpc_entry(200, row, invalid));
        }
        results
            .into_iter()
            .map(|row| row.ok_or_else(invalid))
            .collect()
    }

    /// `call` with its own response bound.
    pub fn call_bounded(
        &self,
        method: &str,
        params: Value,
        limit: usize,
    ) -> Result<Value, BtcError> {
        let stream = self.connect()?;
        self.exchange(stream, method, params, limit, true, false)
    }

    /// `call` for a reply whose long strings do not matter: each is cut to its first 128 bytes
    /// while it is read, and the bound applies to what is left.
    pub fn call_trimmed(
        &self,
        method: &str,
        params: Value,
        limit: usize,
    ) -> Result<Value, BtcError> {
        let stream = self.connect()?;
        self.exchange(stream, method, params, limit, true, true)
    }

    /// Send a long call from a thread of its own, which waits for the reply without a deadline.
    pub fn call_long(&self, method: &str, params: Value, limit: usize) -> LongCall {
        self.call_background(method, params, limit, false)
    }

    /// Send a quick call from a thread of its own, with the ordinary deadline.
    pub fn call_quick(&self, method: &str, params: Value, limit: usize) -> LongCall {
        self.call_background(method, params, limit, true)
    }

    fn call_background(&self, method: &str, params: Value, limit: usize, quick: bool) -> LongCall {
        let (sender, reply) = mpsc::sync_channel(1);
        let socket = Arc::new(Mutex::new(Socket::Connecting));
        let (client, slot, method) = (self.clone(), Arc::clone(&socket), method.to_owned());
        let unstarted = sender.clone();
        let thread = std::thread::Builder::new().spawn(move || {
            let result = client.connect().and_then(|timed| {
                let lost = |e: &dyn std::fmt::Display| BtcError::Network(e.to_string());
                {
                    let mut slot = slot.lock().expect("long call socket");
                    if matches!(*slot, Socket::Closed) {
                        return Err(lost(&"the call was given up"));
                    }
                    *slot = Socket::Open(timed.stream.try_clone().map_err(|e| lost(&e))?);
                }
                client.exchange(timed, &method, params, limit, quick, false)
            });
            let _ = sender.send(result);
        });
        if let Err(e) = thread {
            let _ = unstarted.send(Err(BtcError::Network(format!("no thread: {e}"))));
        }
        LongCall { socket, reply }
    }

    /// Connect under the deadline that the quick exchange goes on to use.
    fn connect(&self) -> Result<Timed, BtcError> {
        let deadline = Instant::now() + self.timeout;
        let failed = |e: &dyn std::fmt::Display| {
            BtcError::Network(format!("connect {}: {e}", self.host_port))
        };
        let mut last = failed(&"no address");
        for address in self.host_port.to_socket_addrs().map_err(|e| failed(&e))? {
            let left = time_left(deadline).map_err(|e| failed(&e))?;
            match TcpStream::connect_timeout(&address, left) {
                Ok(stream) => {
                    return Ok(Timed {
                        stream,
                        deadline: Some(deadline),
                    })
                }
                Err(e) => last = failed(&e),
            }
        }
        Err(last)
    }

    fn exchange(
        &self,
        stream: Timed,
        method: &str,
        params: Value,
        limit: usize,
        quick: bool,
        trim: bool,
    ) -> Result<Value, BtcError> {
        let request = json!({
            "jsonrpc": "1.0",
            "id": "btc-policy-rust",
            "method": method,
            "params": params
        });
        self.exchange_payload(stream, request, limit, quick, trim)
    }

    fn exchange_payload(
        &self,
        mut stream: Timed,
        request: Value,
        limit: usize,
        quick: bool,
        trim: bool,
    ) -> Result<Value, BtcError> {
        let batch = request.is_array();
        let payload = request.to_string();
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
        stream
            .flush()
            .map_err(|e| BtcError::Network(e.to_string()))?;
        if !quick {
            stream.deadline = None;
        }

        if self.operator_framing {
            return read_operator_reply(stream, limit.min(OPERATOR_RESPONSE_BYTES));
        }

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
        } else if let Some(len) = content_length.filter(|_| trim) {
            read_trimmed(&mut reader, len, limit)?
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

        if batch && status == 200 {
            return serde_json::from_slice(&body_bytes)
                .map_err(|e| BtcError::Protocol(format!("invalid JSON-RPC batch: {e}")));
        }
        rpc_result(status, &body_bytes)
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

/// Read the raw response through EOF or one byte past the cap, including the headers. This keeps
/// the caller's deadline in force even if a server holds open a complete-looking reply.
fn read_operator_reply(mut stream: Timed, cap: usize) -> Result<Value, BtcError> {
    let mut raw = Zeroizing::new(vec![0u8; cap + 1]);
    let mut end = 0;
    while end < raw.len() {
        let read = stream
            .read(&mut raw[end..])
            .map_err(|err| BtcError::Network(err.to_string()))?;
        if read == 0 {
            break;
        }
        end += read;
    }
    let raw = &raw[..end];
    if raw.is_empty() {
        return Err(BtcError::Network(
            "the backend closed without a reply".into(),
        ));
    }
    let status = raw
        .iter()
        .position(|byte| *byte == b'\n')
        .and_then(|newline| operator_status(&raw[..newline]));
    let framing = |reason| BtcError::Framing { status, reason };
    if end > cap {
        return Err(framing("RPC response exceeds bound"));
    }
    let lost = || BtcError::Network("the backend closed before the complete reply".into());
    let headers_end = raw.windows(4).position(|part| part == b"\r\n\r\n");
    let headers_end = headers_end.ok_or_else(lost)?;
    let status = status.ok_or_else(|| framing("invalid HTTP status"))?;
    let body = &raw[headers_end + 4..];
    let headers =
        std::str::from_utf8(&raw[..headers_end]).map_err(|_| framing("invalid HTTP headers"))?;
    let mut length = None;
    for line in headers.split("\r\n").skip(1) {
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| framing("invalid HTTP header"))?;
        let value = value.trim_ascii();
        if name.trim_ascii().eq_ignore_ascii_case("transfer-encoding") {
            return Err(framing("unsupported RPC transfer encoding"));
        }
        if name.trim_ascii().eq_ignore_ascii_case("content-length") {
            if length.is_some() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(framing("invalid or duplicate RPC content length"));
            }
            length = Some(
                value
                    .parse::<usize>()
                    .map_err(|_| framing("invalid RPC content length"))?,
            );
        }
    }
    match length {
        Some(len) if len < body.len() => Err(framing("content length differs from the reply")),
        Some(len) if len > body.len() => Err(lost()),
        _ => rpc_result(status, body),
    }
}

fn operator_status(line: &[u8]) -> Option<u16> {
    let line = std::str::from_utf8(line.strip_suffix(b"\r")?).ok()?;
    let (version, tail) = line.split_once(' ')?;
    let code = tail.split(' ').next()?;
    if !matches!(version, "HTTP/1.0" | "HTTP/1.1")
        || code.len() != 3
        || !code.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    code.parse().ok().filter(|code| (100..=599).contains(code))
}

fn rpc_result(status: u16, body_bytes: &[u8]) -> Result<Value, BtcError> {
    let refused = || BtcError::HttpStatus(status, String::from_utf8_lossy(body_bytes).into_owned());
    // Core answers some refusals, such as a full work queue, in plain text.
    let parsed: Value = serde_json::from_slice(body_bytes).map_err(|e| match status {
        400.. => refused(),
        _ => BtcError::Protocol(format!("invalid JSON-RPC response: {e}")),
    })?;

    rpc_entry(status, parsed, refused)
}

fn rpc_entry(
    status: u16,
    mut parsed: Value,
    refused: impl Fn() -> BtcError,
) -> Result<Value, BtcError> {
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
        return Err(refused());
    }
    parsed
        .as_object_mut()
        .and_then(|row| row.remove("result"))
        .ok_or_else(|| BtcError::Protocol("missing result field".into()))
}

fn read_rpc_line(reader: &mut impl BufRead, budget: &mut usize) -> Result<String, BtcError> {
    let mut line = String::new();
    let length = reader.take(*budget as u64)
        .read_line(&mut line)
        .map_err(|err| BtcError::Network(err.to_string()))?;
    *budget -= length;
    if !line.ends_with("\r\n") && *budget > 0 {
        return Err(BtcError::Network(
            "connection lost inside the RPC header".into(),
        ));
    }
    if !line.ends_with("\r\n") {
        return Err(BtcError::Protocol("incomplete or oversized RPC header".into()));
    }
    Ok(line)
}

/// Read `length` bytes of JSON and drop what each string holds past `TRIMMED` bytes. The strings of
/// a block hold no escapes, so none is cut inside one.
fn read_trimmed(
    reader: &mut impl BufRead,
    mut length: usize,
    limit: usize,
) -> Result<Vec<u8>, BtcError> {
    let mut out = Vec::new();
    // The length of the open string so far, and whether its next byte is escaped.
    let (mut open, mut escaped) = (None, false);
    while length > 0 {
        let bytes = reader
            .fill_buf()
            .map_err(|e| BtcError::Network(e.to_string()))?;
        if bytes.is_empty() {
            return Err(BtcError::Network("connection lost inside the reply".into()));
        }
        let size = bytes.len().min(length);
        for byte in &bytes[..size] {
            let quote = *byte == b'"' && !escaped;
            match &mut open {
                Some(run) if !quote => {
                    escaped = *byte == b'\\' && !escaped;
                    *run += 1;
                    if *run > TRIMMED {
                        continue;
                    }
                }
                _ => open = (quote && open.is_none()).then_some(0),
            }
            out.push(*byte);
        }
        if out.len() > limit {
            return Err(BtcError::Protocol("RPC response exceeds bound".into()));
        }
        reader.consume(size);
        length -= size;
    }
    Ok(out)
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
            let mut reply = json!({"chain": chain, "blocks": 1, "bestblockhash": "00",
                "initialblockdownload": false});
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
            "chain": "regtest", "blocks": 1, "bestblockhash": "00", "initialblockdownload": false,
            "signet_challenge": null,
        });
        assert!(serde_json::from_value::<BlockchainInfo>(malformed).is_err());
    }

    /// Answer every connection with `reply`, which gets the socket after the request was read.
    fn server(reply: impl Fn(&mut TcpStream) + Send + 'static) -> BitcoinRpcClient {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap().to_string();
        thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                let _ = stream.read(&mut [0; 4096]).unwrap();
                reply(&mut stream);
            }
        });
        BitcoinRpcClient::with_credentials(address, "u", "p", None)
    }

    #[test]
    fn one_deadline_covers_a_reply_that_drips() {
        let rpc = server(|stream| {
            let body = "{\"result\":true,\"error\":null}";
            let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
            let _ = stream.write_all(head.as_bytes());
            for byte in body.bytes() {
                thread::sleep(Duration::from_millis(40));
                if stream.write_all(&[byte]).is_err() {
                    return;
                }
            }
        });
        assert_eq!(rpc.timeout, Duration::from_secs(60));
        let start = Instant::now();
        let quick = rpc.clone().with_timeout(Duration::from_millis(200));
        assert!(quick
            .call("getblockcount", json!([]))
            .unwrap_err()
            .unanswered());
        assert!(
            start.elapsed() < Duration::from_millis(900),
            "{:?}",
            start.elapsed()
        );
        // The same bytes complete a long call, which outlives the quick deadline.
        let mut long = quick.call_long("scantxoutset", json!([]), 64);
        let reply = loop {
            thread::sleep(Duration::from_millis(10));
            if let Some(reply) = scan::Pending::poll(&mut long) {
                break reply;
            }
        };
        assert_eq!(reply, Ok(json!(true)));
    }

    #[test]
    fn operator_replies_require_eof_and_plain_framing() {
        use scan::Pending;

        // Longer than any delay of a busy machine. No passing run waits for it.
        const PATIENCE: Duration = Duration::from_secs(30);
        let body = r#"{"result":true,"error":null}"#;
        let complete = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let (wrote, written) = mpsc::channel();
        let (close, closing) = mpsc::channel();
        let closing = Mutex::new(closing);
        let held = complete.clone();
        let rpc = server(move |stream| {
            let _ = stream.write_all(held.as_bytes());
            let _ = wrote.send(());
            let _ = closing.lock().unwrap().recv_timeout(PATIENCE);
        })
        .for_operator()
        .with_timeout(Duration::from_millis(150));
        let started = Instant::now();
        let reply = rpc.call("getblockcount", json!([]));
        assert!(
            reply.is_err_and(|err| err.unanswered()),
            "Content-Length is not end of stream"
        );
        assert!(started.elapsed() < PATIENCE / 2);
        written.recv_timeout(PATIENCE).unwrap();
        close.send(()).unwrap();

        let mut scan = rpc.call_long("scantxoutset", json!(["start"]), 256);
        written.recv_timeout(PATIENCE).unwrap();
        thread::sleep(Duration::from_millis(200));
        assert!(scan.poll().is_none(), "the scan must wait for EOF");
        close.send(()).unwrap();
        let finish = |mut call: LongCall| {
            let until = Instant::now() + PATIENCE;
            loop {
                if let Some(reply) = call.poll() {
                    break reply;
                }
                assert!(Instant::now() < until);
                thread::sleep(Duration::from_millis(10));
            }
        };
        assert_eq!(finish(scan), Ok(json!(true)));

        let chunked = format!(
            "HTTP/1.1 200 OK\r\nTrAnSfEr-EnCoDiNg: chunked\r\n\r\n{:x}\r\n{body}\r\n0\r\n\r\n",
            body.len()
        );
        let duplicate = format!(
            "HTTP/1.0 200 OK\r\nContent-Length: {}\r\ncontent-length: {}\r\n\r\n{body}",
            body.len(),
            body.len()
        );
        let signed = format!(
            "HTTP/1.0 200 OK\r\nContent-Length: +{}\r\n\r\n{body}",
            body.len()
        );
        for reply in [chunked, format!("{complete}extra"), duplicate, signed] {
            let rpc =
                server(move |stream| stream.write_all(reply.as_bytes()).unwrap()).for_operator();
            let invalid = |result| {
                matches!(
                    result,
                    Err(BtcError::Framing {
                        status: Some(200),
                        ..
                    })
                )
            };
            assert!(invalid(rpc.call("getblockcount", json!([]))));
            assert!(invalid(finish(rpc.call_long(
                "scantxoutset",
                json!(["start"]),
                256
            ))));
        }
        let cap = complete.len() - 1;
        let rpc =
            server(move |stream| stream.write_all(complete.as_bytes()).unwrap()).for_operator();
        assert_eq!(
            rpc.call_bounded("getblockcount", json!([]), cap),
            Err(BtcError::Framing {
                status: Some(200),
                reason: "RPC response exceeds bound"
            })
        );
    }

    /// A valid block's verbose reply can pass any bound, because it repeats the script of every
    /// spent output three times.
    #[test]
    fn a_trimmed_reply_is_bounded_by_what_it_keeps() {
        let long = "ab".repeat(50_000);
        let body = format!(
            r#"{{"result":{{"a":"{long}","b":["{}","","q\"{long}"],"c":7}},"error":null}}"#,
            "c".repeat(TRIMMED)
        );
        let reply = |body: String, length: usize| {
            let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {length}\r\n\r\n{body}");
            server(move |stream| stream.write_all(head.as_bytes()).unwrap())
        };
        let rpc = reply(body.clone(), body.len());
        assert!(rpc.call_bounded("getblock", json!([]), 1_000).is_err());
        let block = rpc.call_trimmed("getblock", json!([]), 1_000).unwrap();
        assert_eq!(block["a"], long[..TRIMMED]);
        assert_eq!(block["b"][0], "c".repeat(TRIMMED));
        assert_eq!((&block["b"][1], &block["c"]), (&json!(""), &json!(7)));
        assert!(rpc.call_trimmed("getblock", json!([]), 400).is_err());
        let cut = reply(body.clone(), body.len() + 1);
        let error = cut.call_trimmed("getblock", json!([]), 1_000).unwrap_err();
        assert!(error.unanswered(), "{error}");
    }

    #[test]
    fn a_lost_or_overloaded_backend_gives_no_answer() {
        let error = |code| format!("{{\"error\":{{\"code\":{code},\"message\":\"\"}}}}");
        for (status, body, cut, unanswered) in [
            (503, "Work queue depth exceeded".into(), 0, true),
            (200, error(-28), 0, true),
            (200, error(-8), 0, false),
            (200, error(-8), 1, true),
            (200, error(-8), 40, true),
            (200, error(-8), 60, true),
            (401, String::new(), 0, false),
        ] {
            let mut reply = format!(
                "HTTP/1.1 {status} X\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            reply.truncate(reply.len() - cut);
            let shown = reply.clone();
            let rpc = server(move |stream| stream.write_all(reply.as_bytes()).unwrap());
            for rpc in [rpc.clone(), rpc.for_operator()] {
                let error = rpc.call("getblockcount", json!([])).unwrap_err();
                assert_eq!(error.unanswered(), unanswered, "{shown}: {error}");
            }
        }
    }
}

pub mod rev5;

mod destination;
