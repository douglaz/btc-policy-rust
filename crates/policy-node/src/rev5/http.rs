use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use super::transport::{DeadlineSocket, Permit, NET_TIMEOUT};

use policy_fed::rev5::{setup, tls::Caller, MAX_BODY};
use rustls::{ServerConnection, StreamOwned};
use serde_json::{json, Value};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

const HEADER_LIMIT: usize = 16 * 1024;

pub struct Reply {
    pub status: u16,
    pub body: Vec<u8>,
}

impl Reply {
    pub fn json(status: u16, body: Value) -> Self {
        Self {
            status,
            body: serde_json::to_vec(&body).expect("JSON reply"),
        }
    }

    pub fn empty(status: u16) -> Self {
        Self {
            status,
            body: vec![],
        }
    }

    pub fn error(status: u16, detail: &str) -> Self {
        Self::json(status, json!({"error": detail}))
    }

    pub fn limited(seconds: u64) -> Self {
        Self::json(
            429,
            json!({"status": "RATE_LIMITED", "retry_after_secs": seconds}),
        )
    }

    pub fn rejected(code: &str) -> Self {
        Self::json(400, json!({"status": "REJECTED", "reason": code}))
    }

    pub fn accepted() -> Self {
        Self::json(200, json!({"status": "ACCEPTED"}))
    }

    fn header(&self) -> String {
        let reason = match self.status {
            200 => "OK",
            400 => "Bad Request",
            401 => "Unauthorized",
            404 => "Not Found",
            405 => "Method Not Allowed",
            408 => "Request Timeout",
            409 => "Conflict",
            413 => "Content Too Large",
            422 => "Unprocessable Content",
            429 => "Too Many Requests",
            503 => "Service Unavailable",
            _ => "Internal Server Error",
        };
        format!(
            "HTTP/1.1 {} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            self.status, self.body.len()
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Route {
    Sign,
    Channel,
    Health,
    Pending,
    Events(u64),
}

/// What the connection layer needs from the guardian behind it.
pub trait Service {
    /// The largest `/channel` body.
    fn channel_bound(&self) -> usize;
    /// Take the route's own permit before any body byte is read.
    fn admit(&self, route: Route) -> Result<Option<Permit>, Reply>;
    fn handle(&self, member: Option<u16>, route: Route, body: Zeroizing<Vec<u8>>) -> Reply;
}

/// Read one CRLF line within the header budget. A malformed line is `InvalidData`.
fn line(reader: &mut impl BufRead, remaining: &mut usize) -> io::Result<String> {
    let mut line = String::new();
    let len = reader.take(*remaining as u64).read_line(&mut line)?;
    *remaining -= len;
    if !line.ends_with("\r\n") {
        return Err(io::ErrorKind::InvalidData.into());
    }
    line.truncate(len - 2);
    Ok(line)
}

#[derive(Clone, Copy)]
pub struct Admission<'a> {
    pub caller: Caller,
    pub bearer: Option<&'a str>,
}

/// The cursor of `/events?since=`. Anything but a decimal number reads from the start.
fn since(query: &str) -> u64 {
    query
        .strip_prefix("since=")
        .filter(|digits| digits.bytes().all(|byte| byte.is_ascii_digit()))
        .and_then(|digits| digits.parse().ok())
        .unwrap_or(0)
}

/// Read the request line and headers. The error is the reply, or nothing for a dropped caller.
fn read_request(
    reader: &mut impl BufRead,
    admission: Option<Admission<'_>>,
) -> Result<(Route, usize), Option<Reply>> {
    let bad = || Some(Reply::error(400, "invalid request headers"));
    let unread = |error: io::Error| {
        if error.kind() == io::ErrorKind::TimedOut {
            Some(Reply::error(408, "request header timeout"))
        } else {
            bad()
        }
    };
    let mut remaining = HEADER_LIMIT;
    let first_line = line(reader, &mut remaining).map_err(unread)?;
    let fields: Vec<_> = first_line.split(' ').collect();
    let [method, target, version @ ("HTTP/1.1" | "HTTP/1.0")] = fields.as_slice() else {
        return Err(bad());
    };
    // Only `/events` takes a query. On any other route a `?` belongs to an unknown path (`API-2`).
    let (path, query) = match target.split_once('?') {
        Some(("/events", query)) => ("/events", query),
        _ => (*target, ""),
    };
    let write = matches!(path, "/sign" | "/channel");
    if admission.is_some_and(|access| match path {
        "/sign" => access.caller != Caller::Coordinator,
        "/channel" => !matches!(access.caller, Caller::Member(_)),
        _ => false,
    }) {
        return Err(None);
    }
    let (allowed, route) = match path {
        "/sign" => ("POST", Route::Sign),
        "/channel" => ("POST", Route::Channel),
        "/healthz" => ("GET", Route::Health),
        "/pending" => ("GET", Route::Pending),
        "/events" => ("GET", Route::Events(since(query))),
        _ => return Err(Some(Reply::empty(404))),
    };
    if *method != allowed && !(write && admission.is_some()) {
        return Err(Some(Reply::empty(405)));
    }
    let mut length = None;
    let mut chunked = false;
    let mut credentials = 0;
    let mut matched = false;
    loop {
        let field = Zeroizing::new(line(reader, &mut remaining).map_err(unread)?);
        if field.is_empty() {
            break;
        }
        let (name, value) = header(&field).ok_or_else(bad)?;
        if name.eq_ignore_ascii_case("transfer-encoding") {
            if write || *version != "HTTP/1.1" || chunked || !value.eq_ignore_ascii_case("chunked")
            {
                return Err(bad());
            }
            chunked = true;
        }
        if let Some(access) = admission.filter(|_| name.eq_ignore_ascii_case("authorization")) {
            credentials += 1;
            matched = access
                .bearer
                .is_some_and(|expected| bool::from(value.as_bytes().ct_eq(expected.as_bytes())));
        }
        if name.eq_ignore_ascii_case("content-length") {
            if length.is_some()
                || value.is_empty()
                || !value.bytes().all(|byte| byte.is_ascii_digit())
            {
                return Err(bad());
            }
            length = Some(value.parse::<usize>().unwrap_or(usize::MAX));
        }
    }
    if chunked && length.is_some() {
        return Err(bad());
    }
    if let Some(access) = admission {
        let credential = credentials == 1 && matched;
        // The read credential authorizes reads only, so a write that carries it gets no answer.
        if write && credential {
            return Err(None);
        }
        if *method != allowed {
            return Err(Some(Reply::empty(405)));
        }
        if !write && access.caller != Caller::Coordinator && !credential {
            return Err(Some(Reply::empty(401)));
        }
    }
    // A read ignores any content its headers announce, and the connection closes after the reply.
    Ok((route, length.filter(|_| write).unwrap_or(0)))
}

/// Reads through a buffer that is wiped at the end. It takes in the start of a body, and so a PIN
/// (`STO-11`).
struct Wiped<R>(R, io::Cursor<Zeroizing<Vec<u8>>>, usize);

impl<R> Wiped<R> {
    fn new(read: R) -> Self {
        Self(read, io::Cursor::default(), 8192)
    }
}

impl<R: Read> Read for Wiped<R> {
    fn read(&mut self, into: &mut [u8]) -> io::Result<usize> {
        let len = self.fill_buf()?.read(into)?;
        self.consume(len);
        Ok(len)
    }
}

impl<R: Read> BufRead for Wiped<R> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        if self.1.fill_buf()?.is_empty() {
            self.1.set_position(0);
            let buffer = self.1.get_mut();
            buffer.resize(self.2, 0);
            let read = self.0.read(buffer);
            buffer.truncate(*read.as_ref().unwrap_or(&0));
            read?;
        }
        self.1.fill_buf()
    }

    fn consume(&mut self, len: usize) {
        self.1.consume(len);
    }
}

fn exchange<R: Read>(
    reader: &mut Wiped<R>,
    admission: Option<Admission<'_>>,
    service: &impl Service,
    renew: impl FnOnce(&mut R),
) -> Option<Reply> {
    let (route, size) = match read_request(reader, admission) {
        Ok(request) => request,
        Err(reply) => return reply,
    };
    let _permit = match service.admit(route) {
        Ok(permit) => permit,
        Err(reply) => return Some(reply),
    };
    let channel = route == Route::Channel;
    if channel && size > service.channel_bound() {
        return Some(Reply::rejected("OVERSIZED_BODY"));
    }
    if size > MAX_BODY {
        let detail = format!("request body exceeds {MAX_BODY} bytes");
        return Some(Reply::error(413, &detail));
    }
    renew(&mut reader.0);
    let mut bytes = Zeroizing::new(vec![0; size]);
    let member = admission.and_then(|access| match access.caller {
        Caller::Member(id) => Some(id),
        _ => None,
    });
    Some(match reader.read_exact(&mut bytes) {
        Ok(()) => service.handle(member, route, bytes),
        Err(error) if error.kind() == io::ErrorKind::TimedOut => {
            if channel {
                Reply::limited(1)
            } else {
                Reply::error(408, "request body timeout")
            }
        }
        Err(_) if channel => Reply::rejected("MALFORMED_JSON"),
        Err(_) => Reply::error(400, "request body could not be read"),
    })
}

pub fn serve_plain(
    stream: TcpStream,
    arrived: Instant,
    service: &impl Service,
) -> io::Result<()> {
    let mut stream = DeadlineSocket::new(stream, arrived + NET_TIMEOUT)?;
    let mut reader = Wiped::new(&mut stream);
    if let Some(reply) = exchange(&mut reader, None, service, |stream| stream.renew()) {
        stream.renew();
        stream.write_all(reply.header().as_bytes())?;
        stream.write_all(&reply.body)?;
    }
    Ok(())
}

pub fn serve_tls<'a>(
    stream: TcpStream,
    arrived: Instant,
    mut tls: ServerConnection,
    authenticate: impl FnOnce(&ServerConnection) -> Admission<'a>,
    service: &impl Service,
) -> io::Result<()> {
    // One deadline, from the arrival, covers the handshake and the headers (`API-26`).
    let mut socket = DeadlineSocket::new(stream, arrived + NET_TIMEOUT)?;
    tls.complete_io(&mut socket)?;
    if tls.is_handshaking() {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    let access = authenticate(&tls);
    let mut reader = Wiped::new(StreamOwned::new(tls, socket));
    let reply = exchange(&mut reader, Some(access), service, |stream| {
        stream.sock.renew();
    });
    if let Some(reply) = reply {
        write_tls(reader.0, reply)?;
    }
    Ok(())
}

/// WIR-46 uses the same bounded header reader and wiping buffer as the serving routes.
fn setup_headers(
    reader: &mut impl BufRead,
    bound: impl FnOnce(&str) -> bool,
) -> Result<(String, usize), Option<Reply>> {
    let bad = || Some(Reply::error(400, "malformed"));
    let unread = |error: io::Error| {
        if error.kind() == io::ErrorKind::TimedOut {
            Some(Reply::error(408, "timeout"))
        } else {
            bad()
        }
    };
    let mut remaining = HEADER_LIMIT;
    let first = Zeroizing::new(line(reader, &mut remaining).map_err(unread)?);
    let mut fields = first.split(' ');
    let (Some(method), Some(path), Some(version), None) =
        (fields.next(), fields.next(), fields.next(), fields.next())
    else {
        return Err(bad());
    };
    if !matches!(version, "HTTP/1.0" | "HTTP/1.1") || method.is_empty() || path.is_empty() {
        return Err(bad());
    }
    let mut length = None;
    let mut content = None;
    let mut wrong_framing = false;
    loop {
        let field = Zeroizing::new(line(reader, &mut remaining).map_err(unread)?);
        if field.is_empty() {
            break;
        }
        let (name, value) = header(&field).ok_or_else(bad)?;
        if name.eq_ignore_ascii_case("content-type") {
            wrong_framing |= content.replace(value == "application/json").is_some();
        }
        if name.eq_ignore_ascii_case("content-length") {
            wrong_framing |= length.is_some() || value.is_empty()
                || !value.bytes().all(|byte| byte.is_ascii_digit());
            length = Some(value.parse::<usize>().unwrap_or(usize::MAX));
        }
        wrong_framing |= name.eq_ignore_ascii_case("transfer-encoding");
    }
    let limit = setup::body_limit(path).ok_or_else(|| Some(Reply::empty(404)))?;
    if method != "POST" {
        return Err(Some(Reply::empty(405)));
    }
    if path != setup::PAIR_PATH && !bound(path) {
        return Err(None);
    }
    let length = length.filter(|_| !wrong_framing && content == Some(true) && version == "HTTP/1.1")
        .ok_or_else(bad)?;
    if length > limit {
        return Err(Some(Reply::error(413, "too-large")));
    }
    Ok((path.to_owned(), length))
}

fn header_name(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(|byte| {
        byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
    })
}

/// A field's name, and its value without the white space around it.
fn header(field: &str) -> Option<(&str, &str)> {
    let (name, value) = field.split_once(':')?;
    let value = value.trim_matches([' ', '\t']);
    (header_name(name) && !value.bytes().any(|byte| byte.is_ascii_control())).then_some((name, value))
}

struct PrepareBody([u8; setup::PREPARE_LIMIT]);

impl Default for PrepareBody {
    fn default() -> Self {
        Self([0; setup::PREPARE_LIMIT])
    }
}

impl Zeroize for PrepareBody {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

fn read_setup_body(
    stream: &mut impl Read,
    path: &str,
    length: usize,
) -> Result<setup::Request, Reply> {
    let mut decode = |bytes: &mut [u8]| {
        match stream.read_exact(bytes) {
            Ok(()) => setup::Request::decode(path, bytes)
                .ok_or_else(|| Reply::error(400, "malformed")),
            Err(error) if error.kind() == io::ErrorKind::TimedOut => Err(Reply::error(408, "timeout")),
            Err(_) => Err(Reply::error(400, "malformed")),
        }
    };
    if path == setup::PREPARE_PATH {
        let mut body = policy_ffi::locked::Locked::<PrepareBody>::new().map_err(|error| {
            super::log::ERR.say(format!("setup refused backend: {error}"));
            Reply::error(422, "backend")
        })?;
        decode(&mut body.0[..length])
    } else {
        decode(&mut Zeroizing::new(vec![0; length]))
    }
}

pub(super) fn serve_setup(
    stream: TcpStream,
    arrived: Instant,
    mut tls: ServerConnection,
    bound: impl FnOnce(Option<&[u8]>) -> bool,
    handle: impl FnOnce(Option<&[u8]>, setup::Request) -> Option<Reply>,
) -> io::Result<()> {
    let mut socket = DeadlineSocket::new(stream, arrived + NET_TIMEOUT)?;
    tls.complete_io(&mut socket)?;
    if tls.is_handshaking() {
        return Ok(());
    }
    let peer = tls.peer_certificates().and_then(|chain| chain.first()).map(|leaf| leaf.to_vec());
    let mut reader = Wiped::new(StreamOwned::new(tls, socket));
    // Do not pull body bytes into the HTTP reader before authorization.
    reader.2 = 1;
    let reply = match setup_headers(&mut reader, |_| bound(peer.as_deref())) {
        Ok((path, length)) => {
            reader.0.sock.set_deadline(arrived + setup::BODY_WAIT);
            match read_setup_body(&mut reader.0, &path, length) {
                Ok(request) => handle(peer.as_deref(), request),
                Err(reply) => Some(reply),
            }
        }
        Err(reply) => reply,
    };
    if let Some(reply) = reply {
        write_tls(reader.0, reply)?;
    }
    Ok(())
}

fn write_tls(mut stream: StreamOwned<ServerConnection, DeadlineSocket>, reply: Reply) -> io::Result<()> {
    stream.sock.renew();
    stream.conn.writer().write_all(reply.header().as_bytes())?;
    stream.conn.writer().write_all(&reply.body)?;
    stream.conn.send_close_notify();
    stream.sock.cork(true)?;
    let written = stream.conn.complete_io(&mut stream.sock);
    let uncorked = stream.sock.cork(false);
    written?;
    uncorked
}

/// Send one envelope over loopback. A peer may hold its answer while it relays the Carrier, so
/// the reply gets the full deadline and only the connection attempt is short.
pub fn post_plain(
    endpoint: SocketAddr,
    deadline: Instant,
    body: &[u8],
    started: &dyn Fn(),
) -> Option<(u16, Value)> {
    let connect = super::transport::remaining(deadline)
        .ok()?
        .min(Duration::from_millis(800));
    let stream = TcpStream::connect_timeout(&endpoint, connect).ok()?;
    let mut stream = DeadlineSocket::new(stream, deadline).ok()?;
    let (status, body) = post(
        &mut stream,
        &endpoint.to_string(),
        "/channel",
        false,
        body,
        started,
    )?;
    Some((status, serde_json::from_slice(&body).ok()?))
}

/// Post one JSON body and read the bounded reply. `started` runs once bytes are on their way.
pub fn post(
    stream: &mut (impl Read + Write),
    endpoint: &str,
    path: &str,
    keep_alive: bool,
    body: &[u8],
    started: impl FnOnce(),
) -> Option<(u16, Vec<u8>)> {
    const REPLY_LIMIT: usize = 4096;
    let connection = if keep_alive { "keep-alive" } else { "close" };
    let header = format!("POST {path} HTTP/1.1\r\nHost: {endpoint}\r\nContent-Length: {}\r\nContent-Type: application/json\r\nConnection: {connection}\r\n\r\n", body.len());
    stream.write_all(header.as_bytes()).ok()?;
    stream.write_all(body).ok()?;
    stream.flush().ok()?;
    started();
    let mut reader = BufReader::new(stream);
    let mut remaining = HEADER_LIMIT;
    let status = line(&mut reader, &mut remaining)
        .ok()?
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()?;
    let mut length = None;
    loop {
        let field = line(&mut reader, &mut remaining).ok()?;
        if field.is_empty() {
            break;
        }
        let (name, value) = field.split_once(':')?;
        if name.eq_ignore_ascii_case("content-length") {
            if length.is_some() {
                return None;
            }
            length = Some(value.trim().parse::<usize>().ok()?);
        }
    }
    let length = length.filter(|length| *length <= REPLY_LIMIT)?;
    let mut response = vec![0; length];
    reader.read_exact(&mut response).ok()?;
    Some((status, response))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Stub;

    impl Service for Stub {
        fn channel_bound(&self) -> usize {
            4096
        }

        fn admit(&self, _: Route) -> Result<Option<Permit>, Reply> {
            Ok(None)
        }

        fn handle(&self, _: Option<u16>, _: Route, _: Zeroizing<Vec<u8>>) -> Reply {
            Reply::accepted()
        }
    }

    /// Serves its bytes and then times out, like a peer that stops sending.
    struct Stalled<'a>(&'a [u8]);

    impl Read for Stalled<'_> {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            match self.0.read(buffer) {
                Ok(0) => Err(io::ErrorKind::TimedOut.into()),
                result => result,
            }
        }
    }

    fn answer(source: impl Read) -> (u16, String) {
        let mut reader = Wiped::new(source);
        let reply = exchange(&mut reader, None, &Stub, |_| {}).unwrap();
        (reply.status, String::from_utf8(reply.body).unwrap())
    }

    /// `STO-11`: a body arrives with its headers, so the reader in front of it holds its PIN too.
    #[test]
    fn nothing_of_a_body_is_left_when_its_request_ends() {
        use crate::copies::copies;
        let pin = Zeroizing::new(policy_crypto::rev5::random::<32>().unwrap());
        let mut request = Zeroizing::new(Vec::with_capacity(8192));
        request.extend(b"POST /sign HTTP/1.1\r\nContent-Length: 32\r\n\r\n");
        request.extend(pin.as_slice());
        let own = copies(&*pin);
        // A thread frees into a heap of its own, which the scan does not write over.
        let reply = std::thread::scope(|scope| scope.spawn(|| answer(request.as_slice())).join());
        assert_eq!(reply.unwrap().0, 200);
        assert!(copies(&*pin).iter().all(|copy| own.contains(copy)));
    }

    /// `MAN-20`: the PINs of a preparation arrive in locked pages, not in pages that are only wiped.
    #[test]
    fn a_preparation_is_read_into_locked_pages() {
        use crate::copies::copies;
        struct Arrival(Zeroizing<[u8; 32]>, bool);
        impl Read for Arrival {
            fn read(&mut self, into: &mut [u8]) -> io::Result<usize> {
                into[..32].copy_from_slice(&*self.0);
                self.1 = copies(&*self.0).contains(&(into.as_ptr() as usize, true));
                Ok(32)
            }
        }
        let mut body = Arrival(Zeroizing::new(policy_crypto::rev5::random::<32>().unwrap()), false);
        assert!(read_setup_body(&mut body, setup::PREPARE_PATH, 32).is_err());
        assert!(body.1);
    }

    #[test]
    fn each_failure_has_its_own_status_and_body() {
        let request = |path: &str, size: usize| {
            format!("POST {path} HTTP/1.1\r\nContent-Length: {size}\r\n\r\n")
        };
        let limited = r#"{"retry_after_secs":1,"status":"RATE_LIMITED"}"#;
        for (head, status, body) in [
            ("GET /sign HTTP/1.1\r\n\r\n".to_owned(), 405, ""),
            ("POST /pending HTTP/1.1\r\n\r\n".into(), 405, ""),
            ("GET /absent HTTP/1.1\r\n\r\n".into(), 404, ""),
            ("GET /healthz?x=1 HTTP/1.1\r\n\r\n".into(), 404, ""),
            ("GET /healthz? HTTP/1.1\r\n\r\n".into(), 404, ""),
            ("GET /pending?since=1 HTTP/1.1\r\n\r\n".into(), 404, ""),
            ("GET /events/?since=1 HTTP/1.1\r\n\r\n".into(), 404, ""),
            (request("/sign?x=1", 9), 404, ""),
            (request("/sign?", 9), 404, ""),
            (request("/channel?", 9), 404, ""),
            (
                "nonsense\r\n".into(),
                400,
                r#"{"error":"invalid request headers"}"#,
            ),
            (
                "GET /pend".into(),
                408,
                r#"{"error":"request header timeout"}"#,
            ),
            (
                request("/sign", 9),
                408,
                r#"{"error":"request body timeout"}"#,
            ),
            (request("/channel", 9), 429, limited),
            (
                request("/sign", MAX_BODY + 1),
                413,
                r#"{"error":"request body exceeds 1048576 bytes"}"#,
            ),
            (
                request("/channel", 4097),
                400,
                r#"{"reason":"OVERSIZED_BODY","status":"REJECTED"}"#,
            ),
        ] {
            assert_eq!(
                answer(Stalled(head.as_bytes())),
                (status, body.into()),
                "{head}"
            );
        }
        assert_eq!(
            answer(request("/sign", 9).as_bytes()).1,
            r#"{"error":"request body could not be read"}"#
        );
        assert_eq!(answer(request("/sign", 0).as_bytes()).0, 200);
    }

    #[test]
    fn a_read_ignores_its_announced_body_and_closes_the_connection() {
        let served = r#"{"status":"ACCEPTED"}"#;
        for path in [
            "/healthz",
            "/pending",
            "/events",
            "/events?",
            "/events?since=3",
        ] {
            for length in ["0", "1", "1048577", "99999999999999999999999"] {
                let head = format!("GET {path} HTTP/1.1\r\nContent-Length: {length}\r\n\r\n");
                // The body never arrives, so a handler that waited for it would answer 408.
                assert_eq!(answer(Stalled(head.as_bytes())), (200, served.into()));
            }
        }
        for field in [
            "Content-Length: 1\r\nContent-Length: 1",
            "Content-Length: +1",
            "Content-Length:",
            "Transfer-Encoding:",
            "Transfer-Encoding: chunked\r\nContent-Length: 1",
        ] {
            let head = format!("GET /healthz HTTP/1.1\r\n{field}\r\n\r\n");
            assert_eq!(answer(Stalled(head.as_bytes())).0, 400, "{field}");
        }
        let chunked = b"GET /healthz HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n";
        assert_eq!(answer(Stalled(&chunked[..])), (200, served.into()));

        // On a socket: one reply, then the end of the stream, whether or not body bytes came. The
        // bytes here spell a second request, which must get no answer.
        for body in ["", "GET /healthz HTTP/1.1\r\n\r\n"] {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            let head = "GET /healthz HTTP/1.1\r\nContent-Length: 2097152\r\n\r\n";
            client
                .write_all((head.to_owned() + body).as_bytes())
                .unwrap();
            let started = Instant::now();
            serve_plain(listener.accept().unwrap().0, started, &Stub).unwrap();
            let mut reply = String::new();
            client.read_to_string(&mut reply).unwrap();
            assert!(started.elapsed() < NET_TIMEOUT);
            assert_eq!(reply.matches("HTTP/1.1 200 OK").count(), 1);
            assert!(reply.contains("Connection: close\r\n") && reply.ends_with(served));
        }
    }

    #[test]
    fn the_event_cursor_takes_decimal_digits_only() {
        for (query, cursor) in [
            ("since=12", 12),
            ("since=+1", 0),
            ("since=", 0),
            ("since=1&x=y", 0),
            ("since=99999999999999999999", 0),
            ("", 0),
        ] {
            assert_eq!(since(query), cursor, "{query}");
        }
    }

    #[test]
    fn header_names_must_be_nonempty_http_tokens() {
        for (name, status) in [("", 400), ("x y", 400), ("x@y", 400), ("x_1!", 200)] {
            let request = format!("GET /healthz HTTP/1.1\r\n{name}: value\r\n\r\n");
            assert_eq!(answer(request.as_bytes()).0, status, "{name:?}");
        }
        for (value, status) in
            [("a\u{1}b", 400), ("a\u{7f}b", 400), ("a\tb", 400), ("\ta\t ", 200)]
        {
            let request = format!("GET /healthz HTTP/1.1\r\nX-Test:{value}\r\n\r\n");
            assert_eq!(answer(request.as_bytes()).0, status, "{value:?}");
        }
        let request = b"POST /setup/pair HTTP/1.1\r\nContent-Type:\tapplication/json\t\r\nContent-Length: 2\r\n\r\n";
        let mut reader = io::BufReader::new(&request[..]);
        assert!(setup_headers(&mut reader, |_| true).is_ok_and(|(_, length)| length == 2));
    }

    #[test]
    fn routable_routes_require_the_right_proof_before_reading_the_body() {
        let bearer = "Bearer credential";
        let read = |bytes: &[u8], caller| {
            read_request(
                &mut &*bytes,
                Some(Admission {
                    caller,
                    bearer: Some(bearer),
                }),
            )
        };
        assert!(matches!(
            read(b"POST /sign HTTP/1.1\r\n", Caller::Unbound),
            Err(None)
        ));
        assert!(matches!(
            read(b"GET /channel HTTP/1.1\r\n", Caller::Coordinator),
            Err(None)
        ));
        // With a query the path is unknown to every caller.
        for caller in [Caller::Unbound, Caller::Coordinator] {
            assert!(matches!(
                read(b"POST /sign?x=1 HTTP/1.1\r\n", caller),
                Err(Some(Reply { status: 404, .. }))
            ));
        }
        let announced = b"GET /pending HTTP/1.1\r\nContent-Length: 1048577\r\n\r\n";
        assert!(matches!(
            read(announced, Caller::Coordinator),
            Ok((Route::Pending, 0))
        ));
        assert!(matches!(
            read(announced, Caller::Unbound),
            Err(Some(Reply { status: 401, .. }))
        ));
        let write = b"POST /sign HTTP/1.1\r\nAuthorization: Bearer credential\r\n\r\n";
        assert!(matches!(read(write, Caller::Coordinator), Err(None)));
        let other = b"POST /sign HTTP/1.1\r\nAuthorization: Bearer credentials\r\n\r\n";
        assert!(matches!(
            read(other, Caller::Coordinator),
            Ok((Route::Sign, 0))
        ));
        let cursor = b"GET /events?since=x HTTP/1.1\r\n\r\n";
        assert!(matches!(
            read(cursor, Caller::Unbound),
            Err(Some(Reply { status: 401, .. }))
        ));
        let read_auth = b"GET /pending HTTP/1.1\r\nAuthorization: Bearer credential\r\n\r\n";
        assert!(matches!(
            read(read_auth, Caller::Unbound),
            Ok((Route::Pending, 0))
        ));
        let duplicate = b"GET /pending HTTP/1.1\r\nAuthorization: Bearer credential\r\nAuthorization: Bearer credential\r\n\r\n";
        assert!(matches!(
            read(duplicate, Caller::Unbound),
            Err(Some(Reply { status: 401, body })) if body.is_empty()
        ));
        assert!(matches!(
            read(duplicate, Caller::Coordinator),
            Ok((Route::Pending, 0))
        ));
    }
}
