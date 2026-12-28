use std::io::{self, IoSlice, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use rustix::event::{poll, PollFd, PollFlags, Timespec};
use rustix::io::Errno;
use socket2::{Domain, SockAddr, Socket, Type};

/// Bounds one phase of a connection: its headers with any handshake, its body, or its reply.
pub const NET_TIMEOUT: Duration = Duration::from_secs(5);

/// Rides out the failures of a loop that must not end. It waits after each, so that a shortage does
/// not make the loop spin, and it reports one a minute at most.
#[derive(Default)]
pub struct Trouble {
    reported: Option<Instant>,
}

impl Trouble {
    const PAUSE: Duration = Duration::from_millis(100);
    const QUIET: Duration = Duration::from_secs(60);

    pub fn wait(&mut self, action: &str, error: &io::Error) {
        if self.reported.is_none_or(|at| at.elapsed() >= Self::QUIET) {
            let line = format!("WARNING: {action} failed and is tried again: {error}");
            if super::log::ERR.say(line) {
                self.reported = Some(Instant::now());
            }
        }
        // A connection that its peer gave up is no shortage, and must not slow down the others.
        if error.kind() != io::ErrorKind::ConnectionAborted {
            thread::sleep(Self::PAUSE);
        }
    }
}

/// A fixed number of concurrent uses of one surface or resource.
pub struct Permits {
    free: Mutex<usize>,
    freed: Condvar,
}

pub struct Permit(Arc<Permits>);

impl Permits {
    pub fn new(count: usize) -> Arc<Self> {
        Arc::new(Self {
            free: Mutex::new(count),
            freed: Condvar::new(),
        })
    }

    /// Take a permit, waiting for one until the deadline.
    pub fn take(self: &Arc<Self>, deadline: Instant) -> Option<Permit> {
        let free = self.free.lock().expect("permit count");
        let wait = deadline.saturating_duration_since(Instant::now());
        let (mut free, _) = self
            .freed
            .wait_timeout_while(free, wait, |free| *free == 0)
            .expect("permit count");
        *free = free.checked_sub(1)?;
        Some(Permit(Arc::clone(self)))
    }

    pub fn try_take(self: &Arc<Self>) -> Option<Permit> {
        self.take(Instant::now())
    }

    pub fn wait(self: &Arc<Self>) -> Permit {
        let free = self.free.lock().expect("permit count");
        let mut free = self
            .freed
            .wait_while(free, |free| *free == 0)
            .expect("permit count");
        *free -= 1;
        Permit(Arc::clone(self))
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        *self.0.free.lock().expect("permit count") += 1;
        self.0.freed.notify_one();
    }
}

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
        self.renew_for(NET_TIMEOUT);
    }

    pub fn renew_for(&mut self, timeout: Duration) {
        self.deadline = Instant::now() + timeout;
    }

    pub fn set_deadline(&mut self, deadline: Instant) {
        self.deadline = deadline;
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
            let wait = remaining(self.deadline)?;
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
        self.stream
            .set_write_timeout(Some(remaining(self.deadline)?))?;
        self.stream.write(bytes).map_err(expired)
    }

    fn write_vectored(&mut self, buffers: &[IoSlice<'_>]) -> io::Result<usize> {
        self.stream
            .set_write_timeout(Some(remaining(self.deadline)?))?;
        self.stream.write_vectored(buffers).map_err(expired)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn permits_bound_their_holders_and_the_wait_for_one() {
        let permits = Permits::new(1);
        let held = permits.try_take().unwrap();
        assert!(permits.try_take().is_none());
        assert!(permits
            .take(Instant::now() + Duration::from_millis(20))
            .is_none());
        let waiting = thread::spawn({
            let permits = Arc::clone(&permits);
            move || permits.take(Instant::now() + NET_TIMEOUT).is_some()
        });
        drop(held);
        assert!(waiting.join().unwrap());
        assert!(permits.try_take().is_some());
    }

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
