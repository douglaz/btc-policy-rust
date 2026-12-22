#![forbid(unsafe_code)]

//! Operator vault watcher (`btc-policy-operator-rs watch`):
//! Polls guardian `/healthz` states and Bitcoin Core vault UTXOs (`listunspent` + `scantxoutset`
//! fallback) to report fleet quorum health, Lockdown/Poison alerts, and UTXO balance changes.

use crate::federation_status;
use policy_btc::{BitcoinRpcClient, VaultUtxo};
use policy_fed::PeerEndpoint;
use serde::{Deserialize, Serialize};
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WatchSnapshot {
    pub online_guardians: usize,
    pub total_guardians: usize,
    pub locked_down_guardians: usize,
    pub poisoned_guardians: usize,
    pub quorum_healthy: bool,
    pub utxo_count: Option<usize>,
    pub total_vault_sats: Option<u64>,
    pub alerts: Vec<String>,
}

/// Capture one vault health & UTXO snapshot across guardians and optional Bitcoin Core RPC.
pub fn snapshot_vault(
    threshold: usize,
    peers: &[PeerEndpoint],
    vault_descriptor: &str,
    rpc: Option<&BitcoinRpcClient>,
    timeout: Duration,
) -> WatchSnapshot {
    let statuses = federation_status(peers, timeout);
    let mut online = 0usize;
    let mut locked = 0usize;
    let mut poisoned = 0usize;
    let mut alerts = Vec::new();

    for (peer_id, res) in statuses {
        match res {
            Ok(s) => {
                online += 1;
                if s.locked_down {
                    locked += 1;
                    alerts.push(format!("ALERT: guardian {peer_id} is LOCKED DOWN"));
                }
                if s.poisoned {
                    poisoned += 1;
                    alerts.push(format!("ALERT: guardian {peer_id} is POISONED"));
                }
            }
            Err(e) => {
                alerts.push(format!("WARN: guardian {peer_id} unreachable ({e})"));
            }
        }
    }

    let usable = online.saturating_sub(locked.max(poisoned));
    let quorum_healthy = usable >= threshold;
    if !quorum_healthy {
        alerts.push(format!(
            "CRITICAL: usable guardians ({usable}) below threshold ({threshold})"
        ));
    }

    let (utxo_count, total_vault_sats) = match rpc {
        Some(client) => match client.find_vault_utxos(vault_descriptor) {
            Ok(utxos) => {
                let sum: u64 = utxos.iter().map(|u: &VaultUtxo| u.amount_sats).sum();
                (Some(utxos.len()), Some(sum))
            }
            Err(e) => {
                alerts.push(format!("WARN: UTXO scan failed ({e})"));
                (None, None)
            }
        },
        None => (None, None),
    };

    WatchSnapshot {
        online_guardians: online,
        total_guardians: peers.len(),
        locked_down_guardians: locked,
        poisoned_guardians: poisoned,
        quorum_healthy,
        utxo_count,
        total_vault_sats,
        alerts,
    }
}
