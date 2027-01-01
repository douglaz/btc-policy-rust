//! A connection that ends at one absolute deadline, from the name lookup on. The guardians use it
//! with each other, and the Operator's program with them.

use std::io::{self, IoSlice, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::{Duration, Instant};

use rustix::event::{poll, PollFd, PollFlags, Timespec};
use rustix::io::Errno;
use socket2::{SockAddr, Socket};

/// Bounds one phase of a connection: its headers with any handshake, its body, or its reply.
pub const NET_TIMEOUT: Duration = Duration::from_secs(5);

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
    cancelled: Option<Arc<AtomicBool>>,
}

impl DeadlineSocket {
    pub fn new(stream: TcpStream, deadline: Instant) -> io::Result<Self> {
        stream.set_nodelay(true)?;
        Ok(Self {
            stream,
            deadline,
            cancelled: None,
        })
    }

    pub fn renew(&mut self) {
        self.deadline = Instant::now() + NET_TIMEOUT;
    }

    pub fn set_deadline(&mut self, deadline: Instant) {
        self.deadline = deadline;
    }

    pub fn set_cancel(&mut self, cancelled: Arc<AtomicBool>) {
        self.cancelled = Some(cancelled);
    }

    fn wait(&self) -> io::Result<Duration> {
        if self
            .cancelled
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::Acquire))
        {
            return Err(io::ErrorKind::ConnectionAborted.into());
        }
        let left = remaining(self.deadline)?;
        Ok(if self.cancelled.is_some() {
            left.min(Duration::from_millis(100))
        } else {
            left
        })
    }

    fn write_until(
        &self,
        mut write: impl FnMut(&TcpStream) -> io::Result<usize>,
    ) -> io::Result<usize> {
        loop {
            self.stream.set_write_timeout(Some(self.wait()?))?;
            match write(&self.stream).map_err(expired) {
                Err(error)
                    if error.kind() == io::ErrorKind::TimedOut && self.cancelled.is_some() => {}
                result => return result,
            }
        }
    }

    pub fn cork(&self, enabled: bool) -> io::Result<()> {
        rustix::net::sockopt::set_tcp_cork(&self.stream, enabled)?;
        Ok(())
    }
}

/// The TLS engine takes `WouldBlock` for a socket that is merely busy, and would then report an
/// unfinished handshake as progress.
fn expired(error: io::Error) -> io::Error {
    if error.kind() == io::ErrorKind::WouldBlock {
        io::ErrorKind::TimedOut.into()
    } else {
        error
    }
}

impl Read for DeadlineSocket {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        // The kernel may stretch a socket timeout by an eighth. A poll keeps to the deadline.
        loop {
            let wait = self.wait()?;
            let wait = Timespec {
                tv_sec: wait.as_secs() as i64,
                tv_nsec: wait.subsec_nanos().into(),
            };
            match poll(&mut [PollFd::new(&self.stream, PollFlags::IN)], Some(&wait)) {
                Ok(0) | Err(Errno::INTR) => {}
                Ok(_) => return self.stream.read(buffer),
                Err(error) => return Err(error.into()),
            }
        }
    }
}

impl Write for DeadlineSocket {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.write_until(|mut stream| stream.write(bytes))
    }

    fn write_vectored(&mut self, buffers: &[IoSlice<'_>]) -> io::Result<usize> {
        self.write_until(|mut stream| stream.write_vectored(buffers))
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn a_silent_peer_times_out_at_the_deadline() {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let _peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let wait = Duration::from_millis(100);
        let started = Instant::now();
        let mut socket = DeadlineSocket::new(listener.accept().unwrap().0, started + wait).unwrap();
        let error = socket.read(&mut [0; 1]).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() >= wait);
    }
}
