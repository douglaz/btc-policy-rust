#![forbid(unsafe_code)]

//! Autonomous background runtime loops for `btc-policy-node-rs`:
//! 1. Bitcoin Core chain-tip poller driving `ReorgTracker` -> `GuardianNode::handle_reorg`.
//! 2. Wall-clock ticker advancing `GuardianNode::handle_tick` (Hold releases & post-horizon Lockdown).
//! 3. Constant-size 512-byte `NCH-21` peer carrier broadcaster (`Heartbeat` / `Lockdown`).

use crate::{CarrierHttpRequest, GuardianNode, ReorgHttpRequest};
use policy_btc::{BitcoinRpcClient, ReorgTracker, TipSnapshot};
use policy_fed::{CarrierMessage, CarrierSignal, CarrierWire, PeerEndpoint, PeerPsk};
use policy_ffi::Action;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub struct RuntimeConfig {
    pub node_id: u32,
    pub tick_interval: Duration,
    pub reorg_poll_interval: Duration,
    pub peers: Vec<PeerEndpoint>,
    pub peer_psk: PeerPsk,
}

pub struct GuardianRuntime {
    stop: Arc<AtomicBool>,
    handles: Vec<JoinHandle<()>>,
}

impl GuardianRuntime {
    /// Start background ticker/carrier gossip and optional Bitcoin Core chain-tip reorg poller.
    pub fn spawn(
        node: Arc<GuardianNode>,
        rpc: Option<Arc<BitcoinRpcClient>>,
        cfg: RuntimeConfig,
    ) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let mut handles = Vec::new();

        // Thread 1: Wall-clock ticker + constant-size NCH-21 carrier gossip
        {
            let stop_ref = Arc::clone(&stop);
            let node_ref = Arc::clone(&node);
            let peers = cfg.peers.clone();
            let psk = cfg.peer_psk.clone();
            let node_id = cfg.node_id;
            let interval = cfg.tick_interval;
            let epoch = Arc::new(AtomicU64::new(1));

            handles.push(thread::spawn(move || {
                while !stop_ref.load(Ordering::Relaxed) {
                    let now = unix_now_secs();
                    let _ = node_ref.handle_tick(now);

                    // Emit fixed-size 512-byte carrier frame to each peer.
                    // Pre-horizon Duress arming is NOT leaked as Lockdown; only post-horizon
                    // Lockdown/Poison transitions switch the outbound signal from Heartbeat to Lockdown.
                    if let Ok(summary) = node_ref.healthz(now) {
                        let signal = if summary.locked_down || summary.poisoned {
                            CarrierSignal::Lockdown
                        } else {
                            CarrierSignal::Heartbeat
                        };
                        let ep = epoch.fetch_add(1, Ordering::Relaxed);
                        let wire = CarrierWire::encode(
                            &CarrierMessage {
                                sender_id: node_id,
                                epoch: ep,
                                signal,
                            },
                            &psk,
                        );
                        let body = serde_json::to_string(&CarrierHttpRequest {
                            wire_hex: wire.to_hex(),
                        })
                        .unwrap_or_default();
                        for peer in &peers {
                            let _ = post_carrier_fire_and_forget(
                                &peer.host_port,
                                &body,
                                Duration::from_secs(2),
                            );
                        }
                    }

                    sleep_interruptible(interval, &stop_ref);
                }
            }));
        }

        // Thread 2: Optional Bitcoin Core chain-tip reorg poller
        if let Some(rpc_client) = rpc {
            let stop_ref = Arc::clone(&stop);
            let node_ref = Arc::clone(&node);
            let poll_interval = cfg.reorg_poll_interval;

            handles.push(thread::spawn(move || {
                let mut tracker = ReorgTracker::new();
                while !stop_ref.load(Ordering::Relaxed) {
                    if let Ok(info) = rpc_client.get_blockchain_info() {
                        let now = unix_now_secs();
                        if let Some(Action::ChainReorg {
                            new_height,
                            evicted_txids,
                            now: reorg_now,
                        }) = tracker.observe_tip(
                            TipSnapshot {
                                height: info.blocks,
                                block_hash: info.bestblockhash,
                            },
                            Vec::new(),
                            now,
                        ) {
                            let _ = node_ref.handle_reorg(&ReorgHttpRequest {
                                new_height,
                                evicted_txids: evicted_txids
                                    .into_iter()
                                    .map(hex::encode)
                                    .collect(),
                                now: reorg_now,
                            });
                        }
                    }
                    sleep_interruptible(poll_interval, &stop_ref);
                }
            }));
        }

        Self { stop, handles }
    }

    pub fn shutdown(self) {
        self.stop.store(true, Ordering::Relaxed);
        for h in self.handles {
            let _ = h.join();
        }
    }
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn sleep_interruptible(total: Duration, stop: &AtomicBool) {
    let slice = Duration::from_millis(50);
    let mut elapsed = Duration::ZERO;
    while elapsed < total && !stop.load(Ordering::Relaxed) {
        let step = (total - elapsed).min(slice);
        thread::sleep(step);
        elapsed += step;
    }
}

fn post_carrier_fire_and_forget(host_port: &str, body: &str, timeout: Duration) -> std::io::Result<()> {
    let mut stream = TcpStream::connect(host_port)?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    let req = format!(
        "POST /carrier HTTP/1.1\r\nHost: {host_port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes())?;
    stream.flush()?;
    let mut sink = [0u8; 256];
    let _ = stream.read(&mut sink);
    Ok(())
}
