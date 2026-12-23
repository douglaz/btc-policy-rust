use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use policy_fed::rev5::MAX_BODY;
use serde_json::{json, Value};
use zeroize::Zeroizing;

const HEADER_LIMIT: usize = 16 * 1024;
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

    fn write(&self, stream: &mut TcpStream) -> io::Result<()> {
        let reason = match self.status {
            200 => "OK",
            400 => "Bad Request",
            404 => "Not Found",
            405 => "Method Not Allowed",
            409 => "Conflict",
            413 => "Content Too Large",
            429 => "Too Many Requests",
            _ => "Internal Server Error",
        };
        write!(stream, "HTTP/1.1 {} {reason}\r\nContent-Length: {}\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n",
            self.status, self.body.len())?;
        stream.write_all(&self.body)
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

fn line(reader: &mut impl BufRead, remaining: &mut usize) -> Option<String> {
    if *remaining == 0 {
        return None;
    }
    let mut line = String::new();
    let len = reader.take(*remaining as u64).read_line(&mut line).ok()?;
    *remaining -= len;
    line.strip_suffix("\r\n").map(str::to_owned)
}

fn read_request(reader: &mut impl BufRead) -> Result<(Route, usize), Reply> {
    let bad = || Reply::empty(400);
    let mut remaining = HEADER_LIMIT;
    let first_line = line(reader, &mut remaining).ok_or_else(bad)?;
    let fields: Vec<_> = first_line.split(' ').collect();
    let [method, target, "HTTP/1.1" | "HTTP/1.0"] = fields.as_slice() else {
        return Err(bad());
    };
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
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
        _ => return Err(Reply::empty(404)),
    };
    if *method != allowed {
        return Err(Reply::empty(405));
    }
    let mut length = None;
    loop {
        let field = line(reader, &mut remaining).ok_or_else(bad)?;
        if field.is_empty() {
            break;
        }
        let (name, value) = field.split_once(':').ok_or_else(bad)?;
        if name.trim() != name || name.eq_ignore_ascii_case("transfer-encoding") {
            return Err(bad());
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
                return Err(Reply::empty(413));
            }
            length = Some(size);
        }
    }
    Ok((route, length.unwrap_or(0)))
}

pub fn exchange(mut stream: TcpStream, handler: impl FnOnce(Route, &[u8]) -> Reply) {
    let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
    let mut reader = BufReader::new(&mut stream);
    let reply = match read_request(&mut reader) {
        Ok((route, size)) => {
            let mut bytes = Zeroizing::new(vec![0; size]);
            if reader.read_exact(&mut bytes).is_ok() {
                handler(route, &bytes)
            } else if matches!(route, Route::Channel) {
                Reply::rejected("MALFORMED_JSON")
            } else {
                Reply::empty(400)
            }
        }
        Err(reply) => reply,
    };
    let _ = reply.write(&mut stream);
}

pub fn post(endpoint: SocketAddr, body: &[u8]) -> Option<(u16, Value)> {
    let timeout = Duration::from_millis(800);
    let mut stream = TcpStream::connect_timeout(&endpoint, timeout).ok()?;
    stream.set_read_timeout(Some(timeout)).ok()?;
    stream.set_write_timeout(Some(timeout)).ok()?;
    write!(stream, "POST /channel HTTP/1.1\r\nHost: {endpoint}\r\nContent-Length: {}\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n", body.len()).ok()?;
    stream.write_all(body).ok()?;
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
                read_request(&mut &*request),
                Err(Reply { status: 405, .. })
            ));
        }
        let mut oversized = b"POST /sign HTTP/1.1\r\nContent-Length: 1048577\r\n\r\n".as_slice();
        assert!(matches!(
            read_request(&mut oversized),
            Err(Reply { status: 413, .. })
        ));
        let mut boundary = b"POST /sign HTTP/1.1\r\nContent-Length: 1048576\r\n\r\n".as_slice();
        assert!(matches!(
            read_request(&mut boundary),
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
}
