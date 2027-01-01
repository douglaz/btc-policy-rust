//! One bounded exchange with one endpoint of a guardian (`OPR-48` to `OPR-50`). It knows whether a
//! request byte can have left this machine, and judges nothing that comes back.

use policy_btc::{content_length, ended_reply};
use policy_crypto::rev5::Key;
use policy_fed::rev5::{socket, tls, CheckedManifest, Manifest};
use rustls::{ClientConfig, ClientConnection, StreamOwned};
use socket2::{Domain, Socket, Type};
use std::io::{ErrorKind, Read, Write};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Instant;
use zeroize::Zeroizing;

/// The statuses that a guardian answers with, besides 200. Any other number is a text that it chose.
pub(crate) const STATUSES: [u16; 8] = [400, 401, 404, 405, 408, 413, 429, 500];

/// The guardians of one vault as this command reaches them.
pub(crate) struct Guardians {
    /// The pinned endpoints in the order of the manifest.
    endpoints: Vec<Vec<String>>,
    /// What dials each guardian on a network. A loopback vault has none.
    dial: Option<Vec<Arc<ClientConfig>>>,
    /// The read credential of each guardian on a network, where the command was given one.
    bearers: Vec<Option<Bearer>>,
}

/// 64 hexadecimal digits (`WIR-40`).
pub(crate) type Bearer = Zeroizing<Vec<u8>>;

pub(crate) struct Call<'a> {
    /// The method and the path.
    pub(crate) line: &'a str,
    pub(crate) body: &'a [u8],
    /// The most bytes of a reply, its headers included.
    pub(crate) cap: usize,
}

/// What came of one exchange.
pub(crate) enum Exchange {
    /// No byte of the request was written.
    NotSent,
    /// The request, or a part of it, may have arrived.
    Sent(Reply),
}

/// The raw bytes of a reply, wiped when it goes.
pub(crate) struct Reply {
    raw: Zeroizing<Vec<u8>>,
    /// The stream ended, within the cap.
    ended: bool,
    cap: usize,
}

impl Reply {
    /// The status, if there is one, and the body, if the reply is whole.
    pub(crate) fn read(&self) -> (Option<u16>, Option<&[u8]>) {
        let (status, body) = ended_reply(&self.raw);
        (status, body.filter(|_| self.ended))
    }
    pub(crate) fn incomplete(&self) -> bool {
        if self.raw.len() > self.cap { return false; }
        let Some(head) = self.raw.windows(4).position(|part| part == b"\r\n\r\n") else {
            return true;
        };
        matches!(content_length(&self.raw[..head]), Ok(Some(length))
            if length > self.raw.len() - head - 4)
    }

}

#[cfg(test)]
impl Reply {
    pub(crate) fn of(status: u16, body: &str) -> Self {
        let size = body.len();
        let raw = format!("HTTP/1.1 {status} CHOSEN\r\nContent-Length: {size}\r\n\r\n{body}");
        Self {
            raw: Zeroizing::new(raw.into()),
            ended: true,
            cap: usize::MAX,
        }
    }
}

trait Stream: Read + Write {
    fn set_deadline(&mut self, end: Instant);
}

impl Stream for socket::DeadlineSocket {
    fn set_deadline(&mut self, end: Instant) {
        socket::DeadlineSocket::set_deadline(self, end);
    }
}

impl Stream for StreamOwned<ClientConnection, socket::DeadlineSocket> {
    fn set_deadline(&mut self, end: Instant) {
        self.sock.set_deadline(end);
    }
}

impl Guardians {
    /// The credential, where the vault's guardians are on a network, signs the certificate of this
    /// command alone and is not kept (`OPR-47`). A command that only reads can do without it.
    pub(crate) fn new(
        manifest: &Manifest,
        checked: &CheckedManifest,
        credential: Option<&Key>,
        bearers: Vec<Option<Bearer>>,
    ) -> Result<Self, String> {
        let nodes = manifest.nodes.iter();
        let (hash, members) = (checked.hash, &checked.channel_keys);
        Ok(Self {
            endpoints: nodes.map(|node| node.transport_endpoints.clone()).collect(),
            dial: match (checked.loopback, credential) {
                (true, _) => None,
                (false, Some(credential)) => Some(tls::coordinator(hash, credential, members)?),
                (false, None) => Some(tls::unbound(hash, members)?),
            },
            bearers,
        })
    }

    pub(crate) fn for_setup(endpoints: Vec<Vec<String>>, dial: Vec<Arc<ClientConfig>>) -> Self {
        Self { endpoints, dial: Some(dial), bearers: Vec::new() }
    }

    /// The number of endpoints of each guardian.
    pub(crate) fn endpoints(&self) -> Vec<usize> {
        self.endpoints.iter().map(Vec::len).collect()
    }

    /// Ask one endpoint, with everything done by `deadline`.
    pub(crate) fn exchange(
        &self,
        node: usize,
        endpoint: usize,
        call: &Call<'_>,
        deadline: Instant,
    ) -> Exchange {
        self.exchange_checked(node, endpoint, call, deadline, None, || Some(deadline))
    }

    pub(crate) fn exchange_checked(
        &self,
        node: usize,
        endpoint: usize,
        call: &Call<'_>,
        open_until: Instant,
        cancelled: Option<&Arc<AtomicBool>>,
        before_write: impl FnOnce() -> Option<Instant>,
    ) -> Exchange {
        let halted = || cancelled.is_some_and(|flag| flag.load(Ordering::Acquire));
        let name = &self.endpoints[node][endpoint];
        let found = socket::resolve(name, open_until, halted).unwrap_or_default();
        // A silent address of a name must leave time for the next one.
        let opened = (1..=found.len() as u32).rev().zip(found).find_map(|(left, address)| {
            let now = Instant::now();
            let share = open_until.saturating_duration_since(now) / left;
            self.open(node, address, now + share, cancelled)
        });
        let Some(mut stream) = opened else {
            return Exchange::NotSent;
        };
        // A read has no body and says nothing of one.
        let length = match call.body.len() {
            0 => String::new(),
            size => format!("Content-Length: {size}\r\n"),
        };
        // A loopback guardian needs no credential, and nothing hides one there.
        let bearer = self.bearers.get(node).and_then(Option::as_ref).filter(|_| self.dial.is_some());
        let content = if call.line.starts_with("POST /setup/") { "Content-Type: application/json\r\n" } else { "" };
        let start = format!("{} HTTP/1.1\r\nHost: {name}\r\n{length}{content}", call.line);
        // The credential is written into one allocation that is wiped.
        let mut head = Zeroizing::new(Vec::with_capacity(start.len() + 128));
        head.extend(start.as_bytes());
        if let Some(bearer) = bearer {
            head.extend(b"Authorization: Bearer ");
            head.extend(bearer.as_slice());
            head.extend(b"\r\n");
        }
        head.extend(b"Connection: close\r\n\r\n");
        let mut reply = Reply {
            raw: Zeroizing::new(Vec::with_capacity(call.cap + 1)),
            ended: false,
            cap: call.cap,
        };
        let Some(deadline) = (!halted()).then(before_write).flatten() else {
            return Exchange::NotSent;
        };
        stream.set_deadline(deadline);
        let written = stream
            .write_all(&head)
            .and_then(|()| stream.write_all(call.body))
            .and_then(|()| stream.flush());
        if written.is_ok() {
            reply.ended = collect(&mut *stream, &mut reply.raw, call.cap);
        }
        Exchange::Sent(reply)
    }

    /// A connection that is ready for the first byte of the request. A guardian on a network has proved
    /// its sealed key by then, and a failure up to here has sent nothing of the request.
    fn open(
        &self,
        node: usize,
        address: SocketAddr,
        deadline: Instant,
        cancelled: Option<&Arc<AtomicBool>>,
    ) -> Option<Box<dyn Stream>> {
        socket::remaining(deadline).ok()?;
        let socket = Socket::new(Domain::for_address(address), Type::STREAM, None).ok()?;
        socket::start_connect(&socket, address).ok()?;
        let halted = || cancelled.is_some_and(|flag| flag.load(Ordering::Acquire));
        let mut stream = socket::finish_connect(socket, deadline, halted).ok()?;
        if let Some(flag) = cancelled {
            stream.set_cancel(Arc::clone(flag));
        }
        let Some(dial) = &self.dial else {
            return Some(Box::new(stream));
        };
        let mut session = ClientConnection::new(dial[node].clone(), address.ip().into()).ok()?;
        session.complete_io(&mut stream).ok()?;
        if session.is_handshaking() {
            return None;
        }
        Some(Box::new(StreamOwned::new(session, stream)))
    }
}

/// Read to the end of the stream into the space that `raw` has. False if the end did not come.
fn collect(stream: &mut dyn Stream, raw: &mut Vec<u8>, cap: usize) -> bool {
    raw.resize(cap + 1, 0);
    let mut end = 0;
    let ended = loop {
        if end > cap {
            break false;
        }
        match stream.read(&mut raw[end..]) {
            Ok(0) => break true,
            Ok(count) => end += count,
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            // A TLS peer that closes without its farewell. The content-length still judges the body.
            Err(error) => break error.kind() == ErrorKind::UnexpectedEof,
        }
    };
    raw.truncate(end);
    ended
}

#[cfg(test)]
mod tests {
    use super::*;
    use policy_fed::rev5::tls::{classify, Caller, Transport};
    use rustls::{ServerConfig, ServerConnection};
    use std::net::TcpListener;
    use std::thread::JoinHandle;
    use std::time::Duration;

    /// One guardian on a network. Returns who asked and what arrived, and nothing for no handshake.
    fn serve(
        server: Arc<ServerConfig>,
        caller: impl Fn(&[u8]) -> Caller + Send + 'static,
    ) -> (String, JoinHandle<Option<(Caller, Vec<u8>)>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let name = format!("localhost:{}", listener.local_addr().unwrap().port());
        let served = std::thread::spawn(move || {
            let mut stream = listener.accept().unwrap().0;
            let mut session = ServerConnection::new(server).unwrap();
            while session.is_handshaking() {
                session.complete_io(&mut stream).ok()?;
            }
            let shown = session.peer_certificates().and_then(|shown| shown.first());
            let caller = shown.map_or(Caller::Unbound, |der| caller(der));
            let mut stream = StreamOwned::new(session, stream);
            let mut request = Vec::new();
            // The head arrives alone at times. A close before the body is read would reset the connection.
            let whole = |request: &[u8]| match request.starts_with(b"POST") {
                true => request.ends_with(b"BODY"),
                false => request.ends_with(b"close\r\n\r\n"),
            };
            while !whole(&request) {
                let mut part = [0; 256];
                let count = stream.read(&mut part).ok()?;
                request.extend(&part[..count]);
            }
            // No farewell of TLS comes after it.
            stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").unwrap();
            stream.flush().unwrap();
            Some((caller, request))
        });
        (name, served)
    }

    #[test]
    fn a_guardian_on_a_network_proves_itself_before_it_gets_a_byte() {
        let manifest = [5; 32];
        let (credential, channel) = (Key::generate().unwrap(), Key::generate().unwrap());
        let (member, coordinator) = (channel.public_key(), credential.public_key());
        let server = Transport::new(manifest, &channel, &[], None).unwrap().server;
        let stranger = Key::generate().unwrap();
        let stranger = Transport::new(manifest, &stranger, &[], None).unwrap().server;
        let who = move |der: &[u8]| classify(der, &manifest, &[member], &coordinator);
        let (good, asked) = serve(server, who);
        let (bad, refused) = serve(stranger, who);
        let gone = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().to_string();

        let dial = tls::coordinator(manifest, &credential, &[member]).unwrap();
        drop(credential);
        let guardians = Guardians {
            endpoints: vec![vec![gone, bad, good.clone()]],
            dial: Some(dial),
            bearers: vec![],
        };
        let mut call = Call {
            line: "POST /sign",
            body: b"BODY",
            cap: 100,
        };
        let deadline = Instant::now() + Duration::from_secs(30);
        for endpoint in [0, 1] {
            let exchange = guardians.exchange(0, endpoint, &call, deadline);
            assert!(matches!(exchange, Exchange::NotSent), "endpoint {endpoint}");
        }
        assert!(refused.join().unwrap().is_none());
        let Exchange::Sent(reply) = guardians.exchange(0, 2, &call, deadline) else {
            panic!("the guardian was there");
        };
        assert_eq!(reply.read(), (Some(200), Some(&b"ok"[..])));
        let (caller, request) = asked.join().unwrap().unwrap();
        assert_eq!(caller, Caller::Coordinator);
        let head = format!(
            "POST /sign HTTP/1.1\r\nHost: {good}\r\nContent-Length: 4\r\nConnection: close\r\n\r\nBODY"
        );
        assert_eq!(String::from_utf8(request).unwrap(), head);

        // Without the coordinator's key a read shows its credential, and only behind TLS (`WIR-40`).
        let (listener, bearer) = (TcpListener::bind("127.0.0.1:0").unwrap(), "ab".repeat(32));
        let (secret, asked) = serve(Transport::new(manifest, &channel, &[], None).unwrap().server, who);
        let mut reads = Guardians {
            endpoints: vec![vec![secret.clone()]],
            dial: Some(tls::unbound(manifest, &[member]).unwrap()),
            bearers: vec![Some(Zeroizing::new(bearer.clone().into()))],
        };
        let get = Call {
            line: "GET /healthz",
            body: b"",
            cap: 100,
        };
        assert!(matches!(reads.exchange(0, 0, &get, deadline), Exchange::Sent(_)));
        let (caller, request) = asked.join().unwrap().unwrap();
        assert_eq!(caller, Caller::Unbound);
        let head = format!(
            "GET /healthz HTTP/1.1\r\nHost: {secret}\r\nAuthorization: Bearer {bearer}\r\nConnection: close\r\n\r\n"
        );
        assert_eq!(String::from_utf8(request).unwrap(), head);
        reads.endpoints = vec![vec![listener.local_addr().unwrap().to_string()]];
        reads.dial = None;
        let plain = std::thread::spawn(move || {
            let mut request = [0; 512];
            let count = listener.accept().unwrap().0.read(&mut request).unwrap();
            String::from_utf8(request[..count].into()).unwrap()
        });
        reads.exchange(0, 0, &get, deadline);
        assert!(!plain.join().unwrap().contains("Authorization"));

        // A peer that takes the connection and stays silent has got nothing of the request either.
        let silent = TcpListener::bind("127.0.0.1:0").unwrap();
        let quiet = Guardians {
            endpoints: vec![vec![silent.local_addr().unwrap().to_string()]],
            dial: guardians.dial.clone(),
            bearers: vec![],
        };
        let soon = Instant::now() + Duration::from_millis(300);
        assert!(matches!(quiet.exchange(0, 0, &call, soon), Exchange::NotSent));
        assert!(Instant::now() >= soon, "it waited for the handshake");
        // No time and no connection are the same: nothing was sent.
        assert!(matches!(guardians.exchange(0, 2, &call, Instant::now()), Exchange::NotSent));

        // A reply that is over the cap keeps its status alone.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let plain = Guardians {
            endpoints: vec![vec![listener.local_addr().unwrap().to_string()]],
            dial: None,
            bearers: vec![],
        };
        for (cap, whole) in [(40, true), (39, false)] {
            call.cap = cap;
            let peer = listener.try_clone().unwrap();
            let peer = std::thread::spawn(move || {
                let mut stream = peer.accept().unwrap().0;
                stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").unwrap();
                stream.shutdown(std::net::Shutdown::Write).unwrap();
                let _ = stream.read_to_end(&mut Vec::new());
            });
            let exchange = guardians_reply(&plain, &call, deadline);
            assert_eq!(exchange, (Some(200), whole), "{cap}");
            peer.join().unwrap();
        }
    }

    fn guardians_reply(from: &Guardians, call: &Call<'_>, deadline: Instant) -> (Option<u16>, bool) {
        match from.exchange(0, 0, call, deadline) {
            Exchange::Sent(reply) => (reply.read().0, reply.read().1.is_some()),
            Exchange::NotSent => panic!("the peer was there"),
        }
    }
}
