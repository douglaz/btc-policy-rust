use std::collections::BTreeMap;
use std::io;
use std::net::{IpAddr, SocketAddr, TcpListener};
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

/// The addresses that another member connects from, by the host of the endpoint that gave them: a pinned
/// address, or what a host name gave the last time it was resolved, whatever the port.
struct Share {
    places: Arc<Permits>,
    known: Mutex<BTreeMap<String, Vec<IpAddr>>>,
}

/// The places of a listener's connections (`API-26`). One is assigned when a connection arrives, by its
/// source address alone, before any handshake. The address gives a place and no authority.
pub struct Places {
    common: Arc<Permits>,
    shares: BTreeMap<u16, Share>,
}

impl Places {
    const ALL: usize = 128;
    const KEPT: usize = 32;

    /// Every loopback caller has one address, so there is no share.
    pub fn loopback() -> Self {
        Self {
            common: Permits::new(Self::ALL),
            shares: BTreeMap::new(),
        }
    }

    /// `others` are the other members with their pinned endpoints.
    pub fn routable<'a>(others: impl IntoIterator<Item = (u16, &'a [String])>) -> Self {
        let mut shares: BTreeMap<_, _> = others
            .into_iter()
            .map(|(id, endpoints)| {
                let known = endpoints.iter().map(|endpoint| {
                    let literal = endpoint.parse::<SocketAddr>().ok();
                    let address = literal.map(|addr| canonical(addr).ip());
                    (host(endpoint).to_owned(), Vec::from_iter(address))
                });
                let known = Mutex::new(known.collect());
                (id, Share { places: Permits::new(0), known })
            })
            .collect();
        let each = Self::KEPT / shares.len().max(1);
        for share in shares.values_mut() {
            share.places = Permits::new(each);
        }
        Self {
            common: Permits::new(Self::ALL - Self::KEPT),
            shares,
        }
    }

    /// Keep what a member's endpoint has just resolved to.
    pub fn learn(&self, member: u16, endpoint: &str, found: &[SocketAddr]) {
        let Some(share) = self.shares.get(&member).filter(|_| !found.is_empty()) else {
            return;
        };
        let found = found.iter().map(|addr| canonical(*addr).ip()).collect();
        let mut known = share.known.lock().expect("member addresses");
        known.insert(host(endpoint).to_owned(), found);
    }

    /// The place of an arrival, or none if it must be closed. It reads what earlier lookups left and
    /// starts none.
    pub fn assign(&self, source: IpAddr) -> Option<Permit> {
        let source = source.to_canonical();
        self.common.try_take().or_else(|| {
            self.shares
                .values()
                .filter(|share| {
                    let known = share.known.lock().expect("member addresses");
                    known.values().flatten().any(|address| *address == source)
                })
                .find_map(|share| share.places.try_take())
        })
    }
}

/// An endpoint without its port.
pub fn host(endpoint: &str) -> &str {
    endpoint.rsplit_once(':').map_or(endpoint, |(host, _)| host)
}

pub fn canonical(addr: SocketAddr) -> SocketAddr {
    SocketAddr::new(addr.ip().to_canonical(), addr.port())
}

pub fn bind(addr: SocketAddr) -> io::Result<TcpListener> {
    let socket = Socket::new(Domain::for_address(addr), Type::STREAM, None)?;
    if addr.is_ipv6() && addr.ip().is_unspecified() {
        socket.set_only_v6(false)?;
    }
    socket.set_reuse_address(true)?;
    socket.bind(&addr.into())?;
    socket.listen(128)?;
    Ok(socket.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `API-26`: ports are not compared, an address of two members counts for the first with room, and an
    /// IPv4 arrival on an IPv6 socket is its IPv4 address.
    #[test]
    fn a_full_listener_has_places_for_the_addresses_of_members_alone() {
        let endpoints = |list: &[&str]| list.iter().map(|name| name.to_string()).collect::<Vec<_>>();
        let (first, second, third) = (
            endpoints(&["10.0.0.1:9000", "[::ffff:10.0.0.9]:9000"]),
            endpoints(&["10.0.0.2:9000", "guardian.example:9000", "10.0.0.9:7"]),
            endpoints(&["guardian.example:7", "guardian.example:8"]),
        );
        let places = Places::routable([(0, &first[..]), (2, &second), (3, &third)]);
        let take = |source: &str| places.assign(source.parse().unwrap());
        let common: Vec<_> = (0..96).map(|_| take("10.0.0.7").unwrap()).collect();
        assert!(take("10.0.0.7").is_none());
        // 32 places for three members are ten for each.
        let own: Vec<_> = (0..10).map(|_| take("::ffff:10.0.0.1").unwrap()).collect();
        assert!(take("10.0.0.1").is_none());
        let shared: Vec<_> = (0..10).map(|_| take("10.0.0.9").unwrap()).collect();
        assert!(take("10.0.0.9").is_none() && take("10.0.0.2").is_none());
        drop((own, shared));
        assert!(take("10.0.0.3").is_none());
        let found = |text: &str| [text.parse::<SocketAddr>().unwrap()];
        places.learn(3, "guardian.example:8", &found("10.0.0.3:8"));
        places.learn(3, "guardian.example:7", &found("10.0.0.3:7"));
        assert!(take("10.0.0.3").is_some());
        // A lookup that gives nothing changes nothing, and the next address takes the place of the last.
        places.learn(3, "guardian.example:7", &[]);
        assert!(take("10.0.0.3").is_some());
        places.learn(3, "guardian.example:7", &found("10.0.0.4:7"));
        assert!(take("10.0.0.3").is_none() && take("10.0.0.4").is_some());
        drop(common);
        assert!(take("10.0.0.3").is_some());
        let alone = Places::loopback();
        let all: Vec<_> = (0..128).map(|_| alone.assign([127, 0, 0, 1].into())).collect();
        assert!(all.iter().all(Option::is_some) && alone.assign([127, 0, 0, 1].into()).is_none());
    }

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
