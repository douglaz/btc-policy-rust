//! Ports for a server that a test starts a moment later.

use policy_crypto::rev5::random;
use std::net::TcpListener;
use std::sync::Mutex;

/// The next port to try. The tests of one program run side by side, and no port goes to two of them.
static NEXT: Mutex<u16> = Mutex::new(0);

/// Free ports of loopback, below the range from which the system itself takes one. In that range an outgoing
/// connection, or a test that asks for any port, can take a free one before its server starts.
pub fn free_ports(count: u16) -> Vec<u16> {
    let mut next = NEXT.lock().unwrap();
    if *next == 0 {
        *next = 10_000 + u16::from_le_bytes(random::<2>().unwrap()) % 15_000;
    }
    let free = (*next..32_768).filter(|port| TcpListener::bind(("127.0.0.1", *port)).is_ok());
    let ports: Vec<_> = free.take(count.into()).collect();
    assert_eq!(ports.len(), usize::from(count), "no free ports above {next}");
    *next = ports.last().map_or(*next, |port| port + 1);
    ports
}
