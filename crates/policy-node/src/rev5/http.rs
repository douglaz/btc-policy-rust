use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use super::transport::{DeadlineSocket, TLS_TIMEOUT};

use policy_fed::rev5::{tls::Caller, MAX_BODY};
use rustls::{ServerConnection, StreamOwned};
use serde_json::{json, Value};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub(crate) const HEADER_LIMIT: usize = 16 * 1024;
pub const IO_TIMEOUT: Duration = Duration::from_secs(2);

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
            409 => "Conflict",
            413 => "Content Too Large",
            429 => "Too Many Requests",
            _ => "Internal Server Error",
        };
        format!(
            "HTTP/1.1 {} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            self.status, self.body.len()
        )
    }
}

#[derive(Clone, Copy)]
pub enum Route {
    Sign,
    Channel,
    Health,
    Pending,
    Events(u64),
}

pub(crate) fn line(reader: &mut impl BufRead, remaining: &mut usize) -> Option<String> {
    if *remaining == 0 {
        return None;
    }
    let mut line = String::new();
    let len = reader.take(*remaining as u64).read_line(&mut line).ok()?;
    *remaining -= len;
    if !line.ends_with("\r\n") {
        return None;
    }
    line.truncate(len - 2);
    Some(line)
}

#[derive(Clone, Copy)]
pub struct Admission<'a> {
    pub caller: Caller,
    pub bearer: Option<&'a str>,
}

fn read_request(
    reader: &mut impl BufRead,
    admission: Option<Admission<'_>>,
) -> Result<(Route, usize), Option<Reply>> {
    let bad = || Some(Reply::empty(400));
    let mut remaining = HEADER_LIMIT;
    let first_line = line(reader, &mut remaining).ok_or_else(bad)?;
    let fields: Vec<_> = first_line.split(' ').collect();
    let [method, target, "HTTP/1.1" | "HTTP/1.0"] = fields.as_slice() else {
        return Err(bad());
    };
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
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
        "/events" => (
            "GET",
            Route::Events(if query.is_empty() {
                0
            } else {
                query
                    .strip_prefix("since=")
                    .and_then(|since| since.parse().ok())
                    .ok_or_else(bad)?
            }),
        ),
        _ => return Err(Some(Reply::empty(404))),
    };
    if *method != allowed && !(write && admission.is_some()) {
        return Err(Some(Reply::empty(405)));
    }
    let mut length = None;
    let mut credentials = 0;
    let mut matched = false;
    loop {
        let field = Zeroizing::new(line(reader, &mut remaining).ok_or_else(bad)?);
        if field.is_empty() {
            break;
        }
        let (name, value) = field.split_once(':').ok_or_else(bad)?;
        if name.trim() != name || name.eq_ignore_ascii_case("transfer-encoding") {
            return Err(bad());
        }
        if let Some(access) = admission.filter(|_| name.eq_ignore_ascii_case("authorization")) {
            let value = value.trim_matches([' ', '\t']);
            if write
                && value
                    .split_ascii_whitespace()
                    .next()
                    .is_some_and(|scheme| scheme.eq_ignore_ascii_case("bearer"))
            {
                return Err(None);
            }
            credentials += 1;
            matched = access
                .bearer
                .is_some_and(|expected| bool::from(value.as_bytes().ct_eq(expected.as_bytes())));
        }
        if name.eq_ignore_ascii_case("content-length") {
            let value = value.trim();
            if length.is_some()
                || value.is_empty()
                || !value.bytes().all(|byte| byte.is_ascii_digit())
            {
                return Err(bad());
            }
            let size = value.parse::<usize>().unwrap_or(usize::MAX);
            if size > MAX_BODY {
                return Err(Some(Reply::empty(413)));
            }
            length = Some(size);
        }
    }
    if let Some(access) = admission {
        if *method != allowed {
            return Err(Some(Reply::empty(405)));
        }
        if !write && access.caller != Caller::Coordinator && !(credentials == 1 && matched) {
            return Err(Some(Reply::empty(401)));
        }
        if !write {
            return Ok((route, 0));
        }
    }
    Ok((route, length.unwrap_or(0)))
}

fn exchange<R: Read>(
    reader: &mut BufReader<R>,
    admission: Option<Admission<'_>>,
    renew: impl FnOnce(&mut BufReader<R>),
    handler: impl FnOnce(Route, &[u8]) -> Reply,
) -> Option<Reply> {
    match read_request(reader, admission) {
        Ok((route, size)) => {
            renew(reader);
            let mut bytes = Zeroizing::new(vec![0; size]);
            Some(if reader.read_exact(&mut bytes).is_ok() {
                handler(route, &bytes)
            } else if matches!(route, Route::Channel) {
                Reply::rejected("MALFORMED_JSON")
            } else {
                Reply::empty(400)
            })
        }
        Err(reply) => reply,
    }
}

pub fn serve_plain(stream: TcpStream, handler: impl FnOnce(Route, &[u8]) -> Reply) {
    let Ok(mut stream) = DeadlineSocket::new(stream, Instant::now() + IO_TIMEOUT) else {
        return;
    };
    let mut reader = BufReader::new(&mut stream);
    if let Some(reply) = exchange(&mut reader, None, |_| {}, handler) {
        stream.renew_for(IO_TIMEOUT);
        let _ = stream.write_all(reply.header().as_bytes());
        let _ = stream.write_all(&reply.body);
    }
}

pub fn serve_tls<'a>(
    stream: TcpStream,
    mut tls: ServerConnection,
    authenticate: impl FnOnce(&ServerConnection) -> Admission<'a>,
    handler: impl FnOnce(Caller, Route, &[u8]) -> Reply,
) -> io::Result<()> {
    let mut socket = DeadlineSocket::new(stream, Instant::now() + TLS_TIMEOUT)?;
    tls.complete_io(&mut socket)?;
    let access = authenticate(&tls);
    socket.renew();
    let mut reader = BufReader::new(StreamOwned::new(tls, socket));
    let reply = exchange(
        &mut reader,
        Some(access),
        |reader| reader.get_mut().sock.renew(),
        |route, body| handler(access.caller, route, body),
    );
    if let Some(reply) = reply {
        let mut stream = reader.into_inner();
        stream.sock.renew();
        stream.conn.writer().write_all(reply.header().as_bytes())?;
        stream.conn.writer().write_all(&reply.body)?;
        stream.conn.send_close_notify();
        stream.sock.cork(true)?;
        let written = stream.conn.complete_io(&mut stream.sock);
        let uncorked = stream.sock.cork(false);
        written?;
        uncorked?;
    }
    Ok(())
}

pub fn post_plain(endpoint: SocketAddr, body: &[u8]) -> Option<(u16, Value)> {
    let timeout = Duration::from_millis(800);
    let stream = TcpStream::connect_timeout(&endpoint, timeout).ok()?;
    let stream = DeadlineSocket::new(stream, Instant::now() + timeout).ok()?;
    post(stream, &endpoint.to_string(), body)
}

pub fn post(mut stream: impl Read + Write, endpoint: &str, body: &[u8]) -> Option<(u16, Value)> {
    let header = format!("POST /channel HTTP/1.1\r\nHost: {endpoint}\r\nContent-Length: {}\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n", body.len());
    stream.write_all(header.as_bytes()).ok()?;
    stream.write_all(body).ok()?;
    stream.flush().ok()?;
    let mut reader = BufReader::new(stream);
    let mut remaining = HEADER_LIMIT;
    let status = line(&mut reader, &mut remaining)?
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()?;
    let mut length = None;
    loop {
        let field = line(&mut reader, &mut remaining)?;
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
    let length = length?;
    if length > HEADER_LIMIT {
        return None;
    }
    let mut response = vec![0; length];
    reader.read_exact(&mut response).ok()?;
    Some((status, serde_json::from_slice(&response).ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_and_size_boundaries_precede_reading_body() {
        for request in [
            b"GET /sign HTTP/1.1\r\n\r\n".as_slice(),
            b"POST /pending HTTP/1.1\r\n\r\n",
        ] {
            assert!(matches!(
                read_request(&mut &*request, None),
                Err(Some(Reply { status: 405, .. }))
            ));
        }
        let mut oversized = b"POST /sign HTTP/1.1\r\nContent-Length: 1048577\r\n\r\n".as_slice();
        assert!(matches!(
            read_request(&mut oversized, None),
            Err(Some(Reply { status: 413, .. }))
        ));
        let mut boundary = b"POST /sign HTTP/1.1\r\nContent-Length: 1048576\r\n\r\n".as_slice();
        assert!(matches!(
            read_request(&mut boundary, None),
            Ok((Route::Sign, MAX_BODY))
        ));
    }

    #[test]
    fn incomplete_channel_schema_returns_a_structured_rejection() {
        let reason = policy_fed::rev5::wire::Envelope::parse(b"{}")
            .err()
            .unwrap();
        let reply = Reply::rejected(reason);
        assert_eq!(reply.status, 400);
        assert_eq!(
            serde_json::from_slice::<Value>(&reply.body).unwrap(),
            json!({"status": "REJECTED", "reason": "MALFORMED_JSON"})
        );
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
        let write = b"POST /sign HTTP/1.1\r\nAuthorization: Bearer credential\r\n";
        assert!(matches!(read(write, Caller::Coordinator), Err(None)));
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
