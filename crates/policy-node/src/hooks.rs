#![forbid(unsafe_code)]

//! Isolated post-horizon alert hook dispatcher (`M3.5B` hook FD isolation parity).
//!
//! Security properties:
//! - Hooks fire ONLY on post-horizon terminal events (`Lockdown` or `Poison`), NEVER on
//!   pre-horizon Duress arming (preserving Law 1 `SILENCE`).
//! - Child processes run with `env_clear()`, explicit safe env allowlist only, `stdin(Stdio::null())`,
//!   and zero secret material passed via arguments or environment variables.

use std::path::PathBuf;
use std::process::{Command, Stdio};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlertEvent {
    Lockdown,
    Poison,
}

impl AlertEvent {
    pub fn as_str(self) -> &'static str {
        match self {
            AlertEvent::Lockdown => "LOCKDOWN",
            AlertEvent::Poison => "POISON",
        }
    }
}

#[derive(Debug, Clone)]
pub struct HookDispatcher {
    hook_binary: Option<PathBuf>,
    node_id: u32,
}

impl HookDispatcher {
    pub fn disabled(node_id: u32) -> Self {
        Self {
            hook_binary: None,
            node_id,
        }
    }

    pub fn new(node_id: u32, hook_binary: PathBuf) -> Self {
        Self {
            hook_binary: Some(hook_binary),
            node_id,
        }
    }

    /// Execute the configured alert hook in a scrubbed environment with null stdio.
    pub fn dispatch(&self, event: AlertEvent) -> Result<bool, String> {
        let Some(ref bin) = self.hook_binary else {
            return Ok(false);
        };
        let status = Command::new(bin)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("BTC_POLICY_EVENT", event.as_str())
            .env("BTC_POLICY_NODE_ID", self.node_id.to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(|e| format!("hook spawn failed: {e}"))?;
        Ok(status.success())
    }
}
