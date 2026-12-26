#![forbid(unsafe_code)]

//! Operator vault watcher (`btc-policy-operator-rs watch`):
//! Polls guardian `/healthz` states and Bitcoin Core's confirmed vault coins to report fleet
//! quorum health, Lockdown/Poison alerts, and the vault balance.

use crate::{baseline_descriptor, federation_status, DescriptorBackup, OperatorError};
use policy_btc::inventory::{Reader, Stage};
use policy_btc::rev5::Vault;
use policy_btc::scan::Limits;
use policy_btc::vault_script::VaultScript;
use policy_btc::BitcoinRpcClient;
use policy_fed::PeerEndpoint;
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, Ordering};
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

/// The output script that a backup's descriptor stands for. The baseline ceremony's descriptor
/// text is not one that Bitcoin Core accepts, so its script comes from the fields it names.
fn vault_script(descriptor: &str) -> Result<Vec<u8>, OperatorError> {
    if let Ok(vault) = Vault::parse(descriptor) {
        return Ok(vault.script.script_pubkey);
    }
    let script = || {
        let body = descriptor.split('#').next()?;
        let words: Vec<_> = body
            .split(['(', ')', ','])
            .filter(|word| !word.is_empty())
            .collect();
        let at = |name| words.iter().position(|word| *word == name);
        let (user, multi, older) = (words[at("v:pk")? + 1], at("multi")?, at("older")?);
        let threshold: u8 = words.get(multi + 1)?.parse().ok()?;
        let csv: u16 = words.get(older + 1)?.parse().ok()?;
        let end = multi + 2 + words[multi + 2..].iter().position(|word| *word == "and_v")?;
        let guardians = &words[multi + 2..end];
        let key = |text: &&str| hex::decode(text).ok()?.try_into().ok();
        let same = baseline_descriptor(user, threshold.into(), &guardians.join(","), csv.into());
        let keys = guardians.iter().map(key).collect::<Option<_>>()?;
        VaultScript::compile(key(&user)?, threshold, keys, csv)
            .ok()
            .filter(|_| same == body)
    };
    let unknown = || OperatorError::InvalidBackup("unknown vault descriptor form".into());
    script()
        .map(|script| script.script_pubkey)
        .ok_or_else(unknown)
}

/// The confirmed coins of the backup's vault, however long the full scan takes (`OPR-50`,
/// `OPR-82`). `scanning` says whether Bitcoin Core may be running a scan of this program.
fn vault_coins(
    backup: &DescriptorBackup,
    rpc: &BitcoinRpcClient,
    scanning: &AtomicBool,
) -> Result<(usize, u64), OperatorError> {
    let script = vault_script(&backup.vault_descriptor)?;
    let rpc = rpc.clone().for_operator();
    let inventory = Reader {
        backend: &rpc,
        script: &script,
        // Bitcoin Core's name for the network.
        network: match backup.network.as_str() {
            "testnet" => "test",
            other => other,
        },
        limits: Limits::FIXED,
        say: &mut |text| eprintln!("{text}"),
        stage: &|stage| scanning.store(stage == Stage::Scanning, Ordering::Release),
    }
    .read()
    .map_err(|error| OperatorError::Io(error.to_string()))?;
    let total = inventory.coins.values().try_fold(0u64, |sum, coin| {
        sum.checked_add(coin.amount)
            .ok_or_else(|| OperatorError::Io("the vault balance overflows".into()))
    })?;
    Ok((inventory.coins.len(), total))
}

/// Capture one vault health & UTXO snapshot across guardians and optional Bitcoin Core RPC. The
/// guardians are asked last, so a long scan does not make their reports old.
pub fn snapshot_vault(
    threshold: usize,
    peers: &[PeerEndpoint],
    backup: &DescriptorBackup,
    rpc: Option<&BitcoinRpcClient>,
    timeout: Duration,
    scanning: &AtomicBool,
) -> WatchSnapshot {
    let coins = rpc.map(|rpc| vault_coins(backup, rpc, scanning));
    let statuses = federation_status(peers, timeout);
    let mut online = 0usize;
    let mut locked = 0usize;
    let mut poisoned = 0usize;
    let mut alerts = Vec::new();

    for (peer_id, res) in statuses {
        match res {
            Ok(s) => {
                online += 1;
                if s.locked_down() {
                    locked += 1;
                    alerts.push(format!("ALERT: guardian {peer_id} is LOCKED DOWN"));
                }
                if s.poisoned() {
                    poisoned += 1;
                    alerts.push(format!("ALERT: guardian {peer_id} is POISONED"));
                }
                if let Some(warning) = s.escape_warning() {
                    alerts.push(format!("WARN: guardian {peer_id}: {warning}"));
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

    let (utxo_count, total_vault_sats) = match coins {
        Some(Ok((count, total))) => (Some(count), Some(total)),
        Some(Err(e)) => {
            alerts.push(format!("WARN: reading the vault's coins failed ({e})"));
            (None, None)
        }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{seal_ceremony, tests::sample_spec};
    use crate::{GuardianReport, SealedCeremony};

    #[test]
    fn a_baseline_backup_names_the_script_its_ceremony_funds() {
        let sealed: SealedCeremony = seal_ceremony(&sample_spec()).unwrap();
        let spec = sample_spec();
        let key = |text: &String| hex::decode(text).unwrap().try_into().unwrap();
        let keys = spec.guardian_pubkeys_hex.iter().map(key).collect();
        let funded = VaultScript::compile(key(&spec.user_pubkey_hex), 2, keys, 144).unwrap();
        let descriptor = &sealed.vault_descriptor;
        assert_eq!(vault_script(descriptor).unwrap(), funded.script_pubkey);
        for bad in [
            descriptor.replace("or_d", "or_i"),
            descriptor.replace("older(144)", "older(0144)"),
            "wsh(pk(02))".into(),
        ] {
            assert!(vault_script(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_reader_says_when_a_guardian_does_not_report_its_chain_sync() {
        let report = |sync: &str| -> GuardianReport {
            serde_json::from_str(&format!(
                r#"{{"serving":true,"locked_down":false,"last_deadline_tick":10,"generation_claimed":true,"vault_wallet_serving":false{sync}}}"#
            ))
            .unwrap()
        };
        let sync = |state: &str, ready: bool| {
            report(&format!(
                r#","vault_chain_sync":{{"state":"{state}","percent":null,"automatic_escape_chain_ready":{ready}}}"#
            ))
            .escape_warning()
        };
        assert_eq!(sync("ready", true), None);
        assert!(sync("scanning", false).unwrap().contains("unavailable"));
        let silent = report("").escape_warning().unwrap();
        assert!(silent.contains("does not report vault_chain_sync"));
    }
}
