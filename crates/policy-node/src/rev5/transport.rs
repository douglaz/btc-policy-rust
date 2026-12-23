use std::io::{self, IoSlice, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use rustix::event::{poll, PollFd, PollFlags, Timespec};
use rustix::io::Errno;
use socket2::{Domain, SockAddr, Socket, Type};

pub const TLS_TIMEOUT: Duration = Duration::from_secs(5);

pub fn canonical(addr: SocketAddr) -> SocketAddr {
    SocketAddr::new(addr.ip().to_canonical(), addr.port())
}

pub fn bind(addr: SocketAddr) -> io::Result<TcpListener> {
    let socket = Socket::new(Domain::for_address(addr), Type::STREAM, None)?;
    if addr.is_ipv6() && addr.ip().is_unspecified() {
        socket.set_only_v6(false)?;
    }
    socket.bind(&addr.into())?;
    socket.listen(128)?;
    Ok(socket.into())
}

pub fn remaining(deadline: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|duration| !duration.is_zero())
        .ok_or_else(|| io::Error::from(io::ErrorKind::TimedOut))
}

pub fn resolve(
    endpoint: &str,
    deadline: Instant,
    cancelled: impl Fn() -> bool,
) -> io::Result<Vec<SocketAddr>> {
    if let Ok(address) = endpoint.parse() {
        return Ok(vec![address]);
    }
    // System lookups can outlive a dial. Bound their number and give them only the route.
    static LOOKUPS: AtomicUsize = AtomicUsize::new(0);
    LOOKUPS
        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |count| {
            (count < 64).then_some(count + 1)
        })
        .map_err(|_| io::Error::other("resolver capacity reached"))?;
    let (send, receive) = mpsc::sync_channel(1);
    let endpoint = endpoint.to_owned();
    if let Err(error) = thread::Builder::new().spawn(move || {
        let found = endpoint.to_socket_addrs().map(|answers| answers.collect());
        LOOKUPS.fetch_sub(1, Ordering::Relaxed);
        let _ = send.send(found);
    }) {
        LOOKUPS.fetch_sub(1, Ordering::Relaxed);
        return Err(error);
    }
    loop {
        if cancelled() {
            return Err(io::ErrorKind::ConnectionAborted.into());
        }
        match receive.recv_timeout(remaining(deadline)?.min(Duration::from_millis(50))) {
            Ok(result) => return result,
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                return Err(io::Error::other("resolver stopped"));
            }
        }
    }
}

pub fn start_connect(socket: &Socket, addr: SocketAddr) -> io::Result<()> {
    socket.set_nonblocking(true)?;
    match socket.connect(&SockAddr::from(addr)) {
        Err(err) if err.raw_os_error() == Some(Errno::INPROGRESS.raw_os_error()) => Ok(()),
        result => result,
    }
}

pub fn finish_connect(
    socket: Socket,
    deadline: Instant,
    cancelled: impl Fn() -> bool,
) -> io::Result<DeadlineSocket> {
    let mut fds = [PollFd::new(&socket, PollFlags::OUT)];
    loop {
        if cancelled() {
            return Err(io::ErrorKind::ConnectionAborted.into());
        }
        let timeout = remaining(deadline)?.min(Duration::from_millis(50));
        let timeout = Timespec {
            tv_sec: 0,
            tv_nsec: timeout.subsec_nanos().into(),
        };
        match poll(&mut fds, Some(&timeout)) {
            Ok(0) | Err(Errno::INTR) => continue,
            Ok(_) => break,
            Err(error) => return Err(error.into()),
        }
    }
    if let Some(error) = socket.take_error()? {
        return Err(error);
    }
    socket.set_nonblocking(false)?;
    DeadlineSocket::new(socket.into(), deadline)
}

pub struct DeadlineSocket {
    stream: TcpStream,
    deadline: Instant,
}

impl DeadlineSocket {
    pub fn new(stream: TcpStream, deadline: Instant) -> io::Result<Self> {
        stream.set_nodelay(true)?;
        Ok(Self { stream, deadline })
    }

    pub fn renew(&mut self) {
        self.renew_for(TLS_TIMEOUT);
    }

    pub fn renew_for(&mut self, timeout: Duration) {
        self.deadline = Instant::now() + timeout;
    }

    pub fn cork(&self, enabled: bool) -> io::Result<()> {
        rustix::net::sockopt::set_tcp_cork(&self.stream, enabled)?;
        Ok(())
    }
}

impl Read for DeadlineSocket {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.stream
            .set_read_timeout(Some(remaining(self.deadline)?))?;
        self.stream.read(buffer)
    }
}

impl Write for DeadlineSocket {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.stream
            .set_write_timeout(Some(remaining(self.deadline)?))?;
        self.stream.write(bytes)
    }

    fn write_vectored(&mut self, buffers: &[IoSlice<'_>]) -> io::Result<usize> {
        self.stream
            .set_write_timeout(Some(remaining(self.deadline)?))?;
        self.stream.write_vectored(buffers)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}
