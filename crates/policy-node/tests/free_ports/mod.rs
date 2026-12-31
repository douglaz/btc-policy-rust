//! Ports for a server that a test starts a moment later.

use policy_crypto::rev5::random;
use std::net::TcpListener;

/// Free ports of loopback, below the range from which the system itself takes one. In that range an outgoing
/// connection, or a test that asks for any port, can take a free one before its server starts.
pub fn free_ports(count: u16) -> Vec<u16> {
    let first = 10_000 + u16::from_le_bytes(random::<2>().unwrap()) % 20_000;
    let free = (first..32_768).filter(|port| TcpListener::bind(("127.0.0.1", *port)).is_ok());
    let ports: Vec<_> = free.take(count.into()).collect();
    assert_eq!(ports.len(), usize::from(count), "no free ports above {first}");
    ports
}
