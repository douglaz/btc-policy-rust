#![forbid(unsafe_code)]

use policy_crypto::{GuardianKey, KdfParams, PinSlots};
use policy_ffi::PolicyConfig;
use policy_node::{spawn_http_server, GuardianNode};
use std::env;
use std::sync::Arc;

fn main() {
    let bind = env::args()
        .nth(1)
        .unwrap_or_else(|| "127.0.0.1:18440".to_string());
    let cfg = PolicyConfig {
        hot_max_tx: 100_000,
        hot_max_window: 250_000,
        hot_window_secs: 3600,
        max_fee_sats: 10_000,
        hold_secs: 300,
        duress_delay_secs: 600,
        dust_relay_fee: 3000,
    };
    let pins = PinSlots::enroll(
        KdfParams::TEST_FAST,
        b"normal-poc-pin",
        b"duress-poc-pin",
        [0x11; 16],
        [0x22; 16],
    )
    .expect("enroll demo PIN slots");
    let key = GuardianKey::from_bytes([0x42; 32]);
    let node = Arc::new(GuardianNode::new(cfg, pins, key).expect("init verified Lean kernel"));
    let (addr, handle) = spawn_http_server(node, &bind).expect("bind HTTP server");
    eprintln!("btc-policy-node-rs (Lean 4 PolicyCore FFI) listening on http://{addr}");
    handle.join().expect("server thread");
}
