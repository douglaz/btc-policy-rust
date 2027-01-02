//! The `/healthz` report (`API-19`), as a guardian serves it and as the Operator reads it.

use policy_btc::chain::{ChainSync, SyncState};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Health {
    pub serving: bool,
    pub locked_down: bool,
    pub last_deadline_tick: Option<u64>,
    #[serde(deserialize_with = "attempt")]
    pub setup_attempt: String,
    pub vault_wallet_serving: bool,
    /// Absent from a guardian that does not report it yet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_chain_sync: Option<VaultChainSync>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub history_used: Option<u8>,
    /// Present under the routable form only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peers: Option<Vec<PeerRow>>,
}

fn attempt<'de, D: serde::Deserializer<'de>>(source: D) -> Result<String, D::Error> {
    let value = String::deserialize(source)?;
    policy_btc::rev5::hex_bytes::<32>(&value).map_err(serde::de::Error::custom)?;
    Ok(value)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultChainSync {
    pub state: SyncState,
    pub percent: Option<u8>,
    pub automatic_escape_chain_ready: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerRow {
    pub member: u16,
    pub ok: bool,
    pub failing_since: Option<u64>,
}

impl From<ChainSync> for VaultChainSync {
    fn from(sync: ChainSync) -> Self {
        Self {
            state: sync.state,
            percent: sync.percent,
            automatic_escape_chain_ready: sync.state == SyncState::Ready,
        }
    }
}

impl VaultChainSync {
    /// Why Automatic Escape cannot work now, or nothing when its chain prerequisite holds.
    pub fn warning(&self) -> Option<String> {
        let reason = match self.state {
            _ if self.automatic_escape_chain_ready => return None,
            SyncState::Ready => "the guardian does not call it ready",
            SyncState::Stalled => "the full scan does not advance or waits for a retry",
            SyncState::Scanning => "a full scan is running",
            SyncState::CatchingUp => "the vault's coins are behind the chain tip",
            SyncState::NeverSynced => "the vault's coins have not been read yet",
        };
        let done = self.percent.map(|done| format!(", {done}% done"));
        let done = done.unwrap_or_default();
        Some(format!("Automatic Escape is unavailable: {reason}{done}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Both published fixtures of `API-19`, and the report of a guardian without the new member.
    #[test]
    fn the_health_fixtures_survive_a_round_trip() {
        let head = r#"{"serving":true,"locked_down":false,"last_deadline_tick":1757456400,"setup_attempt":"ea0092a24c0a9e9940082122aa2bd91b1b46d683838fbaea3d8c230b5c56a34b","vault_wallet_serving":true"#;
        let sync = r#","vault_chain_sync":{"state":"ready","percent":null,"automatic_escape_chain_ready":true}"#;
        let peers = r#","peers":[{"member":1,"ok":true,"failing_since":null},{"member":2,"ok":false,"failing_since":1757456380}]"#;
        let used = r#","history_used":0"#;
        for tail in ["", &format!("{sync}{used}"), &format!("{sync}{used}{peers}")] {
            let text = format!("{head}{tail}}}");
            let health: Health = serde_json::from_str(&text).unwrap();
            assert_eq!(health.vault_chain_sync.is_some(), !tail.is_empty());
            assert_eq!(health.history_used, (!tail.is_empty()).then_some(0));
            assert_eq!(serde_json::to_string(&health).unwrap(), text);
        }
        // The WIR-9 decoder fixture has the same history field with Lockdown set.
        let locked = format!("{head}{sync}{used}}}").replace("locked_down\":false", "locked_down\":true");
        let health: Health = serde_json::from_str(&locked).unwrap();
        assert!(health.locked_down);
        assert_eq!(serde_json::to_string(&health).unwrap(), locked);
    }

    #[test]
    fn only_a_ready_cache_carries_no_warning() {
        for (state, name) in [
            (SyncState::Ready, "ready"),
            (SyncState::Stalled, "stalled"),
            (SyncState::Scanning, "scanning"),
            (SyncState::CatchingUp, "catching_up"),
            (SyncState::NeverSynced, "never_synced"),
        ] {
            for percent in [None, Some(0), Some(100)] {
                let packed = ChainSync { state, percent }.pack();
                let sync = VaultChainSync::from(ChainSync::unpack(packed));
                assert_eq!(serde_json::to_value(sync.state).unwrap(), name);
                assert_eq!(sync.percent, percent);
                assert_eq!(sync.warning().is_none(), state == SyncState::Ready);
            }
        }
    }
}
