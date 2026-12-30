use std::io;
use std::net::{SocketAddr, TcpListener};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

pub use policy_fed::rev5::socket::*;
use socket2::{Domain, Socket, Type};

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
}
