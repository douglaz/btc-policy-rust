#![forbid(unsafe_code)]

//! Pure-std Bitcoin Core JSON-RPC client, supervised full UTXO-set scan with the readers built on
//! it, vault scripts and transactions.

pub mod account;
pub mod address;
pub mod amount;
pub mod chain;
pub mod compose;
pub mod escape_proof;
pub mod inventory;
pub mod psbt;
pub mod recovery;
pub mod scan;
pub mod secret;
#[cfg(test)]
mod scripted;
pub mod signer;
pub mod tx;
pub mod descriptor;
pub mod vault_script;
pub mod view;
pub mod wallet;

use secret::{read_secret, Unread};
use serde::de::IgnoredAny;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};
use zeroize::{Zeroize, Zeroizing};

/// Default bound on a Bitcoin Core JSON-RPC response body (8 MiB). `call_bounded` takes another.
pub const MAX_RPC_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
pub(crate) const OPERATOR_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
/// The one deadline of a quick call, from before connect to the complete reply (`WTC-4`).
pub const QUICK_CALL: Duration = Duration::from_secs(60);
const MAX_RPC_HEADER_BYTES: usize = 16 * 1024;
/// The largest backend cookie (`OPR-17`).
const COOKIE_LIMIT: usize = 4_096;
/// The id of every request that is not in a batch.
const REQUEST_ID: &str = "btc-policy-rust";
/// The one method whose reply has a closed shape (`OPR-32`).
pub(crate) const SPENDER: &str = "gettxspendingprevout";
/// Why a reply that crosses its cap is no answer (`OPR-50`).
pub(crate) const OVER_CAP: &str = "RPC response exceeds bound";
/// How Bitcoin Core's text begins when it lacks a block.
const MISSING_BLOCK: &str = "Block not available";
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
    /// A reply of the right shape that contradicts the rest of the chain's evidence (`OPR-82`).
    Evidence(&'static str),
    Ffi(String),
    /// A budget of a Spend composition is used up. It names the limit (`OPR-84`).
    Budget(&'static str),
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

    /// Core's answer when it knows a block and does not have its transactions. It shares its code
    /// with many other refusals.
    pub(crate) fn missing_block(&self) -> bool {
        matches!(self, Self::Rpc { code: -1, message } if message.starts_with(MISSING_BLOCK))
    }

    /// The same failure in this program's words. The backend chose the text of a refusal and its number, so
    /// no text of it may reach a diagnostic, and only a number that this program knows (`OPR-8`). Another
    /// one becomes 0, which no refusal has.
    fn in_own_words(self) -> Self {
        match self {
            Self::HttpStatus(status, _) => {
                let reason = match status {
                    401 | 403 => "the backend refused the credentials",
                    503 => "the backend is too busy",
                    _ => "the backend refused the request",
                };
                let status = Some(status).filter(known).unwrap_or(0);
                Self::HttpStatus(status, reason.into())
            }
            error if error.missing_block() => Self::Rpc {
                code: -1,
                message: MISSING_BLOCK.into(),
            },
            Self::Rpc { code, .. } => {
                let (code, message) = match code {
                    -1 => (code, "the backend refused the call"),
                    -5 => (code, "not found"),
                    -8 => (code, "a parameter was refused, or a scan is running"),
                    -22 => (code, "the backend cannot decode the transaction"),
                    -25 | -26 => (code, "the transaction was refused"),
                    -27 => (code, "the transaction is already in the chain"),
                    -28 => (code, "the backend is starting"),
                    -32601 => (code, "the backend has no such call"),
                    _ => (0, "the backend refused the call, with a number that this program does not know"),
                };
                let message = message.into();
                Self::Rpc { code, message }
            }
            other => other,
        }
    }
}

/// The HTTP statuses that Bitcoin Core gives.
fn known(status: &u16) -> bool {
    [200, 400, 401, 403, 404, 405, 500, 503].contains(status)
}

impl std::fmt::Display for BtcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BtcError::Network(s) => write!(f, "RPC network error: {s}"),
            BtcError::HttpStatus(0, s) => write!(f, "RPC HTTP: {s}"),
            BtcError::HttpStatus(c, s) => write!(f, "RPC HTTP {c}: {s}"),
            BtcError::Framing {
                status: Some(code),
                reason,
            } if known(code) => write!(f, "RPC HTTP {code}: {reason}"),
            BtcError::Framing { reason, .. } => write!(f, "RPC response: {reason}"),
            BtcError::Rpc { code: 0, message } => write!(f, "Bitcoin Core RPC error: {message}"),
            BtcError::Rpc { code, message } => {
                write!(f, "Bitcoin Core RPC error {code}: {message}")
            }
            BtcError::Protocol(s) => write!(f, "RPC protocol error: {s}"),
            BtcError::Evidence(s) => write!(f, "RPC protocol error: {s}"),
            BtcError::Ffi(s) => write!(f, "Lean BtcCodec FFI error: {s}"),
            BtcError::Budget(limit) => write!(f, "composition budget exhausted: {limit}"),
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

#[derive(Clone)]
enum Login {
    /// The value of the authorization header.
    Held(Zeroizing<Vec<u8>>),
    /// A cookie file that is read again for each call and held for none (`OPR-17`).
    Cookie(PathBuf),
}

/// Pure-std HTTP/1.1 Bitcoin Core JSON-RPC 1.0 client with zeroized Basic/cookie auth.
#[derive(Clone)]
pub struct BitcoinRpcClient {
    host_port: String,
    wallet_path: String,
    login: Login,
    timeout: Duration,
    until: Option<Instant>,
    operator_framing: bool,
    /// The raw bytes of every complete reply so far, for the budget of a composition (`OPR-84`).
    received: Arc<AtomicU64>,
}

impl BitcoinRpcClient {
    /// Connect using explicit `user:password` credentials (stored in zeroized memory).
    pub fn with_credentials(
        host_port: impl Into<String>,
        user: &str,
        password: &str,
        wallet_name: Option<&str>,
    ) -> Self {
        let mut line = Zeroizing::new(Vec::with_capacity(user.len() + 1 + password.len()));
        for part in [user, ":", password] {
            line.extend_from_slice(part.as_bytes());
        }
        let wallet_path = match wallet_name {
            Some(w) if !w.is_empty() => format!("/wallet/{w}"),
            _ => "/".to_string(),
        };
        Self {
            host_port: host_port.into(),
            wallet_path,
            login: Login::Held(basic(&line)),
            timeout: QUICK_CALL,
            until: None,
            operator_framing: false,
            received: Arc::default(),
        }
    }

    /// Connect using a Bitcoin Core `.cookie` file, which each call reads anew. One that this user
    /// does not hold alone is refused at once (`OPR-16`).
    pub fn from_cookie_file(
        host_port: impl Into<String>,
        cookie: impl Into<PathBuf>,
    ) -> Result<Self, BtcError> {
        let cookie = cookie.into();
        cookie_login(&cookie)?;
        Ok(Self {
            host_port: host_port.into(),
            wallet_path: "/".into(),
            login: Login::Cookie(cookie),
            timeout: QUICK_CALL,
            until: None,
            operator_framing: false,
            received: Arc::default(),
        })
    }

    /// The Operator's client with a private cookie file, which each call reads anew. So a restart
    /// of Bitcoin Core during a long scan does not end the command.
    pub fn with_cookie_file(address: SocketAddr, cookie: impl Into<PathBuf>) -> Self {
        Self {
            host_port: address.to_string(),
            wallet_path: "/".into(),
            login: Login::Cookie(cookie.into()),
            timeout: QUICK_CALL,
            until: None,
            operator_framing: true,
            received: Arc::default(),
        }
    }

    /// The same backend at the endpoint of one of its wallets. A name may hold any character.
    pub fn at_wallet(&self, name: &str) -> Self {
        let mut wallet_path = "/wallet/".to_owned();
        for byte in name.bytes() {
            match byte {
                b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z' | b'-' | b'.' | b'_' => wallet_path.push(byte.into()),
                _ => wallet_path += &format!("%{byte:02X}"),
            }
        }
        Self {
            wallet_path,
            ..self.clone()
        }
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Give a series of quick calls one outer deadline, without extending any call's own bound.
    pub fn until(mut self, deadline: Instant) -> Self {
        self.until = Some(deadline);
        self
    }

    /// Require the Operator backend's raw-wire cap and framing (OPR-50).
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
        let deadline = self.until.map_or(deadline, |until| until.min(deadline));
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
            "id": REQUEST_ID,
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
        let login = match &self.login {
            Login::Held(value) => value.clone(),
            Login::Cookie(path) => cookie_login(path)?,
        };
        let head = format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nAuthorization: ",
            self.wallet_path, self.host_port
        );
        let tail = format!(
            "\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
            payload.len()
        );
        // One allocation, so that no unwiped copy of the credential is left behind.
        let mut req = Zeroizing::new(Vec::with_capacity(head.len() + login.len() + tail.len()));
        for part in [head.as_bytes(), &login, tail.as_bytes()] {
            req.extend_from_slice(part);
        }
        drop(login);
        stream
            .write_all(&req)
            .map_err(|e| BtcError::Network(e.to_string()))?;
        stream
            .flush()
            .map_err(|e| BtcError::Network(e.to_string()))?;
        drop(req);
        if !quick {
            stream.deadline = None;
        }

        if self.operator_framing {
            let limit = limit.min(OPERATOR_RESPONSE_BYTES);
            let lookup = request["method"] == SPENDER;
            return read_operator_reply(stream, limit, lookup, &self.received)
                .map_err(BtcError::in_own_words);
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
        rpc_result(status, &body_bytes, None)
    }

    pub fn get_blockchain_info(&self) -> Result<BlockchainInfo, BtcError> {
        let v = self.call("getblockchaininfo", json!([]))?;
        serde_json::from_value(v).map_err(|e| BtcError::Protocol(e.to_string()))
    }

    pub fn send_raw_transaction(&self, raw_tx_hex: &str) -> Result<String, BtcError> {
        let v = self.call("sendrawtransaction", json!([raw_tx_hex]))?;
        v.as_str()
            .map(ToOwned::to_owned)
            .ok_or_else(|| BtcError::Protocol("sendrawtransaction non-string".into()))
    }
}

/// The authorization header's value from a cookie file: one `user:password` line in a regular file
/// that only this user can read (`OPR-16`, `OPR-17`). A file that is not there is no answer: Core
/// removes its cookie when it stops and writes another when it starts.
fn cookie_login(path: &Path) -> Result<Zeroizing<Vec<u8>>, BtcError> {
    let text = read_secret("the cookie file", path, COOKIE_LIMIT).map_err(|err| match err {
        Unread::Absent(reason) => BtcError::Network(reason),
        Unread::Refused(reason) => BtcError::Protocol(reason),
    })?;
    let line = text.trim_ascii();
    if std::str::from_utf8(line).is_err()
        || !line.contains(&b':')
        || line.iter().any(|byte| matches!(byte, b'\r' | b'\n'))
    {
        let path = path.display();
        let reason = format!("the cookie file {path} must hold one short user:password line");
        return Err(BtcError::Protocol(reason));
    }
    Ok(basic(line))
}

/// The authorization header's value for a `user:password` line, written into one buffer (`OPR-17`).
fn basic(line: &[u8]) -> Zeroizing<Vec<u8>> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    const BASIC: &[u8] = b"Basic ";
    let mut login = Zeroizing::new(vec![0; BASIC.len() + line.len().div_ceil(3) * 4]);
    login[..BASIC.len()].copy_from_slice(BASIC);
    STANDARD
        .encode_slice(line, &mut login[BASIC.len()..])
        .expect("the buffer has the encoded size");
    login
}

/// The bytes of one reply in the one allocation that is made for it. The part that was opened for reading
/// is wiped when it goes. Most replies are far below the cap, and the rest of the space never held a byte.
struct Received(Vec<u8>);

impl Received {
    /// The free space after `end`, which is opened a piece at a time up to `most`. It never moves.
    fn room(&mut self, end: usize, most: usize) -> &mut [u8] {
        if end == self.0.len() {
            let open = (end + (64 << 10)).min(most);
            debug_assert!(open <= self.0.capacity());
            self.0.resize(open, 0);
        }
        &mut self.0[end..]
    }
}

impl Drop for Received {
    fn drop(&mut self) {
        self.0.as_mut_slice().zeroize();
    }
}

/// Read one raw reply, its headers included, into a buffer of one byte more than the cap (`OPR-50`).
/// It ends with the bytes that its one content-length declares, and without one it is no reply. The
/// backend can hold a finished connection open, so this side closes it.
fn read_operator_reply(
    mut stream: Timed,
    cap: usize,
    lookup: bool,
    received: &AtomicU64,
) -> Result<Value, BtcError> {
    let mut raw = Received(Vec::with_capacity(cap + 1));
    let (mut end, mut head, mut total) = (0, None, None);
    while end <= cap {
        let read = stream
            .read(raw.room(end, cap + 1))
            .map_err(|err| BtcError::Network(err.to_string()))?;
        if read == 0 {
            break;
        }
        let from = end.saturating_sub(3);
        end += read;
        if head.is_none() {
            let blank = raw.0[from..end].windows(4).position(|part| part == b"\r\n\r\n");
            head = blank.map(|at| from + at);
            total = head.and_then(|head| {
                // Only a final response ends at its length.
                let first = raw.0[..head].split(|byte| *byte == b'\n').next()?;
                operator_status(first).filter(|status| *status >= 200)?;
                let length = content_length(&raw.0[..head]).ok()??;
                length.checked_add(head + 4).filter(|total| *total <= cap)
            });
        }
        if let Some(total) = total.filter(|total| *total <= end) {
            // What follows is not part of the reply, whether it came in this read or not.
            end = total;
            break;
        }
    }
    let _ = stream.stream.shutdown(Shutdown::Both);
    let raw = &raw.0[..end];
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
        return Err(framing(OVER_CAP));
    }
    let lost = || BtcError::Network("the backend closed before the complete reply".into());
    let head = head.ok_or_else(lost)?;
    let status = status.ok_or_else(|| framing("invalid HTTP status"))?;
    if status < 200 {
        return Err(framing("not a final HTTP response"));
    }
    let body = &raw[head + 4..];
    match content_length(&raw[..head]).map_err(framing)? {
        Some(length) if length > body.len() => Err(lost()),
        None => Err(framing("no RPC content length")),
        Some(_) => {
            received.fetch_add(end as u64, Ordering::Relaxed);
            let result = rpc_result(status, body, Some(REQUEST_ID))?;
            if lookup {
                serde_json::from_slice::<Lookup>(body).map_err(|_| rev5::error("a malformed spender lookup"))?;
            }
            Ok(result)
        }
    }
}

/// The spender lookup, whose fields `OPR-32` lists. Only a reader of its fields sees one that is there
/// twice, because a map keeps the last of them.
#[derive(Deserialize)]
#[allow(dead_code)]
struct Lookup {
    id: IgnoredAny,
    error: Option<IgnoredAny>,
    result: (Spender,),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct Spender {
    txid: IgnoredAny,
    vout: IgnoredAny,
    spendingtxid: Option<IgnoredAny>,
    spendingtx: Option<IgnoredAny>,
}

/// The status of a reply that ended with its stream, if its first line is one, and its body if the
/// headers prove it whole: no transfer encoding, and one content-length that is the body's own
/// (`OPR-50`).
pub fn ended_reply(raw: &[u8]) -> (Option<u16>, Option<&[u8]>) {
    let line = raw.iter().position(|byte| *byte == b'\n');
    let Some(status) = line.and_then(|newline| operator_status(&raw[..newline])) else {
        return (None, None);
    };
    let head = raw.windows(4).position(|part| part == b"\r\n\r\n");
    let body = head.filter(|_| status >= 200).and_then(|head| {
        let body = &raw[head + 4..];
        (content_length(&raw[..head]) == Ok(Some(body.len()))).then_some(body)
    });
    (Some(status), body)
}

/// The one content-length of a header block after its first line, if it has any.
pub fn content_length(headers: &[u8]) -> Result<Option<usize>, &'static str> {
    let headers = std::str::from_utf8(headers).map_err(|_| "invalid HTTP headers")?;
    let mut length = None;
    for line in headers.split("\r\n").skip(1) {
        let (name, value) = line.split_once(':').ok_or("invalid HTTP header")?;
        let value = value.trim_ascii();
        if name.trim_ascii().eq_ignore_ascii_case("transfer-encoding") {
            return Err("unsupported RPC transfer encoding");
        }
        if name.trim_ascii().eq_ignore_ascii_case("content-length") {
            if length.is_some() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err("invalid or duplicate RPC content length");
            }
            length = Some(value.parse().map_err(|_| "invalid RPC content length")?);
        }
    }
    Ok(length)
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

/// The result in a reply of one JSON value. With an id, the reply must be to that request.
fn rpc_result(status: u16, body_bytes: &[u8], id: Option<&str>) -> Result<Value, BtcError> {
    let refused = || BtcError::HttpStatus(status, String::from_utf8_lossy(body_bytes).into_owned());
    // Core answers some refusals, such as a full work queue, in plain text.
    let parsed: Value = serde_json::from_slice(body_bytes).map_err(|e| match status {
        400.. => refused(),
        _ => BtcError::Protocol(format!("invalid JSON-RPC response: {e}")),
    })?;
    if id.is_some_and(|id| parsed["id"] != id) {
        return Err(match status {
            400.. => refused(),
            _ => BtcError::Protocol("the reply is not to this request".into()),
        });
    }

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

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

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
    fn an_operator_reply_ends_at_its_one_content_length_or_with_the_stream() {
        // Longer than any delay of a busy machine. No passing run waits for it.
        const PATIENCE: Duration = Duration::from_secs(10);
        let (gone, closed) = mpsc::channel();
        // Send these parts one after the other. Then hold the connection until the program closes it.
        let backend = |parts: &[&str], hold: bool| {
            let parts: Vec<_> = parts.iter().map(|part| part.to_string()).collect();
            let gone = gone.clone();
            let rpc = server(move |stream| {
                for part in &parts {
                    let _ = stream.write_all(part.as_bytes());
                    thread::sleep(Duration::from_millis(30));
                }
                if hold {
                    let _ = stream.read(&mut [0]);
                    let _ = gone.send(());
                }
            });
            rpc.for_operator().with_timeout(PATIENCE)
        };
        let ask = |rpc: &BitcoinRpcClient| rpc.call("getblockcount", json!([]));
        let body = r#"{"result":true,"error":null,"id":"btc-policy-rust"}"#;
        let size = body.len();
        let head = |fields: String| format!("HTTP/1.1 200 OK\r\n{fields}\r\n\r\n");
        let one = head(format!("Content-Length: {size}"));
        let complete = format!("{one}{body}");

        let started = Instant::now();
        let more = format!("{complete}extra");
        for parts in [&[&complete[..]][..], &[&more], &[&complete, "extra"], &[&one[..9], &one[9..], body]] {
            let mut long = backend(parts, true).call_long("scantxoutset", json!(["start"]), 256);
            closed.recv_timeout(PATIENCE).expect("the program closes the connection");
            let reply = loop {
                if let Some(reply) = scan::Pending::poll(&mut long) {
                    break reply;
                }
                thread::sleep(Duration::from_millis(1));
            };
            assert_eq!((reply, ask(&backend(parts, true))), (Ok(json!(true)), Ok(json!(true))));
            closed.recv_timeout(PATIENCE).unwrap();
        }
        assert!(started.elapsed() < PATIENCE, "no reply waits for its deadline");

        // Without one good content-length no reply is whole, and only the end of the stream says so.
        let short = head(format!("Content-Length: {}", size + 1)) + body;
        let twice = head(format!("Content-Length: {size}\r\ncontent-length: {size}")) + body;
        let signed = head(format!("Content-Length: +{size}")) + body;
        let chunked = head("TrAnSfEr-EnCoDiNg: chunked".into());
        let chunked = format!("{chunked}{size:x}\r\n{body}\r\n0\r\n\r\n");
        let both = head(format!("Content-Length: {size}\r\nTransfer-Encoding: chunked")) + body;
        let none = head("Server: x".into()) + body;
        let interim = complete.replace("200 OK", "100 Continue");
        for reply in [&short, &twice, &signed, &chunked, &both, &none, &interim] {
            let held = backend(&[reply], true).with_timeout(Duration::from_millis(150));
            assert!(ask(&held).is_err_and(|error| error.unanswered()), "{reply}");
            let ended = ask(&backend(&[reply], false));
            let right = match ended {
                Err(BtcError::Network(_)) => reply == &short,
                Err(BtcError::Framing { status, .. }) => status == Some(if reply == &interim { 100 } else { 200 }),
                _ => false,
            };
            assert!(right, "{reply}");
        }
        let other = body.replace("rust", "node");
        for body in [&other, &format!("{body}{{}}")] {
            let reply = head(format!("Content-Length: {}", body.len())) + body;
            assert!(matches!(ask(&backend(&[&reply], false)), Err(BtcError::Protocol(_))), "{body}");
        }
        assert_eq!(
            backend(&[&complete], false).call_bounded("getblockcount", json!([]), complete.len() - 1),
            Err(BtcError::Framing {
                status: Some(200),
                reason: "RPC response exceeds bound"
            })
        );
    }

    #[test]
    fn a_refusal_shows_only_a_number_that_this_program_knows() {
        let shown = |error: BtcError| error.in_own_words().to_string();
        let rpc = |code| shown(BtcError::Rpc { code, message: "7".into() });
        let http = |status| shown(BtcError::HttpStatus(status, "7".into()));
        let framing = |status| shown(BtcError::Framing { status: Some(status), reason: OVER_CAP });
        let digits = |text: &str| text.bytes().filter(u8::is_ascii_digit).count();
        for text in [rpc(-777), rpc(-4_321), rpc(77), rpc(i64::MIN), http(418), http(599), framing(418)] {
            assert_eq!(digits(&text), 0, "{text}");
        }
        for (text, number) in [(rpc(-8), "-8"), (rpc(-32601), "-32601"), (http(401), "401"), (framing(200), "200")] {
            assert!(text.contains(number) && digits(&text) < 6, "{text}");
        }
        // Framing keeps the status itself (`OPR-50`).
        let framed = BtcError::Framing { status: Some(418), reason: OVER_CAP };
        assert_eq!(framed.clone().in_own_words(), framed);
    }

    #[test]
    fn the_spender_lookup_has_each_field_once() {
        let ask = |method: &str, body: String| {
            let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}", body.len());
            let rpc = server(move |stream| stream.write_all(head.as_bytes()).unwrap());
            rpc.for_operator().call(method, json!([]))
        };
        let end = r#","error":null,"id":"btc-policy-rust"}"#;
        let coin = r#""txid":"aa","vout":1"#;
        let spent = r#""spendingtxid":"bb","spendingtx":"00""#;
        for (row, more, taken) in [
            (format!("{{{coin}}}"), "", true),
            (format!("{{{coin},{spent}}}"), "", true),
            (format!("{{{coin},\"vout\":1}}"), "", false),
            (format!("{{{coin},{spent},\"spendingtx\":\"01\"}}"), "", false),
            (format!("{{{coin},{spent},\"spending\\u0074x\":\"01\"}}"), "", false),
            (format!("{{{coin}}}"), r#","result":[]"#, false),
        ] {
            let reply = ask(SPENDER, format!("{{\"result\":[{row}]{more}{end}"));
            assert_eq!(reply.is_ok(), taken, "{row}{more}: {reply:?}");
        }
        // The clause fixes no other shape.
        assert!(ask("getmempoolinfo", format!("{{\"result\":{{\"a\":1,\"a\":1}}{end}")).is_ok());
    }

    #[test]
    fn the_operators_client_reads_a_private_cookie_for_each_call_and_quotes_no_refusal() {
        use std::os::unix::fs::PermissionsExt;
        let folder = std::env::temp_dir().join(format!("cookie-{}", std::process::id()));
        std::fs::create_dir(&folder).unwrap();
        let cookie = folder.join("cookie");
        let write = |text: &[u8], mode| {
            std::fs::write(&cookie, text).unwrap();
            std::fs::set_permissions(&cookie, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        let expected = Arc::new(Mutex::new(String::new()));
        let shared = Arc::clone(&expected);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let mut request = vec![0; 8_192];
                let size = stream.read(&mut request).unwrap();
                let request = String::from_utf8_lossy(&request[..size]).into_owned();
                let line = format!("\r\nAuthorization: {}\r\n", shared.lock().unwrap());
                let body = if request.contains(&line) {
                    r#"{"id":"btc-policy-rust","error":{"code":-5,"message":"CHOSEN-BY-THE-BACKEND"}}"#
                } else {
                    "CHOSEN-BY-THE-BACKEND"
                };
                let size = body.len();
                let _ = write!(
                    stream,
                    "HTTP/1.1 401 No\r\nContent-Length: {size}\r\n\r\n{body}"
                );
            }
        });
        let rpc = BitcoinRpcClient::with_cookie_file(address, &cookie);
        let call = || rpc.call("getblockcount", json!([])).unwrap_err();
        for login in ["user:first", "user:second\n"] {
            write(login.as_bytes(), 0o600);
            let header = basic(login.trim().as_bytes());
            *expected.lock().unwrap() = String::from_utf8(header.to_vec()).unwrap();
            let error = call();
            assert!(matches!(error, BtcError::Rpc { code: -5, .. }), "{error}");
            assert!(!error.to_string().contains("CHOSEN"), "{error}");
        }
        write(b"user:other", 0o600);
        let error = call().to_string();
        assert!(error.contains("401") && !error.contains("CHOSEN"), "{error}");

        write(&[b"user:", &[b'x'; COOKIE_LIMIT - 5][..]].concat(), 0o600);
        assert!(call().to_string().contains("401"), "exactly the cap");
        for (text, mode) in [
            (&[b"user:", &[b'x'; COOKIE_LIMIT - 4][..]].concat()[..], 0o600),
            (b"user:other", 0o640),
            (b"nocolon", 0o600),
            (b"user:a\nb", 0o600),
            (b"user:\xff", 0o600),
        ] {
            write(text, mode);
            assert!(matches!(call(), BtcError::Protocol(_)), "{text:?}");
            assert!(BitcoinRpcClient::from_cookie_file(address.to_string(), &cookie).is_err());
        }
        let link = folder.join("link");
        std::os::unix::fs::symlink(&cookie, &link).unwrap();
        write(b"user:other", 0o600);
        let linked = BitcoinRpcClient::with_cookie_file(address, &link);
        let refused = linked.call("getblockcount", json!([])).unwrap_err();
        assert!(matches!(refused, BtcError::Protocol(_)), "{refused}");
        std::fs::remove_file(&cookie).unwrap();
        // Bitcoin Core is between two starts.
        assert!(call().unanswered());
        std::fs::remove_dir_all(&folder).unwrap();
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
        let error = |code| {
            json!({"id": REQUEST_ID, "error": {"code": code, "message": ""}}).to_string()
        };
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
