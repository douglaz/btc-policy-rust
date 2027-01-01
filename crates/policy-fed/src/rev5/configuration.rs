//! The canonical vault configuration (WIR-15), shared by all guardians.

use super::{array, quote, CheckedManifest, GuardianConfig, Manifest};
use std::fmt::Write;

impl GuardianConfig {
    pub fn render(&self) -> String {
        self.text(false)
    }

    pub fn unsigned_text(&self) -> String {
        self.text(true)
    }

    fn text(&self, unsigned: bool) -> String {
        let mut text = String::from("# btc-policy vault configuration. It holds no secret.\n");
        let number = |value: &dyn ToString| Some(value.to_string());
        let budget = &self.pin_attempt_budget;
        let top = [
            ("protocol_version", number(&self.protocol_version)),
            ("network", Some(quote(&self.network))),
            ("policy_version", number(&self.policy_version)),
            ("descriptor", Some(quote(&self.descriptor))),
            ("escape_descriptor", Some(quote(&self.escape_descriptor))),
            ("allowlist", Some(array(&self.allowlist))),
            (
                "coordinator_auth_pubkey",
                Some(quote(&self.coordinator_auth_pubkey)),
            ),
            ("max_derivation_index", number(&self.max_derivation_index)),
            ("hot_max_per_tx", number(&self.hot_max_per_tx)),
            ("hot_max_per_window", number(&self.hot_max_per_window)),
            ("hot_window_secs", number(&self.hot_window_secs)),
            (
                "refresh_min_interval_secs",
                number(&self.refresh_min_interval_secs),
            ),
            ("refresh_max_feerate", number(&self.refresh_max_feerate)),
            ("escape_coverage_pct", number(&self.escape_coverage_pct)),
            ("escape_feerate_floor", number(&self.escape_feerate_floor)),
            ("hold_secs", number(&self.hold_secs)),
            (
                "max_commitment_age_secs",
                number(&self.max_commitment_age_secs),
            ),
            (
                "combine_slack_secs",
                self.combine_slack_secs.map(|value| value.to_string()),
            ),
            ("duress_delay_secs", number(&self.duress_delay_secs)),
            (
                "epsilon_secs",
                self.epsilon_secs.map(|value| value.to_string()),
            ),
            (
                "delivery_horizon_secs",
                self.delivery_horizon_secs.map(|value| value.to_string()),
            ),
            ("read_auth", self.read_auth.then(|| "true".into())),
        ];
        table(&mut text, &top);
        text.push_str("\n[pin_attempt_budget]\n");
        table(
            &mut text,
            &[
                ("max_attempts", number(&budget.max_attempts)),
                ("window_secs", number(&budget.window_secs)),
                ("backoff_schedule", Some(array(&budget.backoff_schedule))),
                ("lockout_secs", number(&budget.lockout_secs)),
            ],
        );
        if let Some(operator) = &self.escape_operator {
            text.push_str("\n[escape_operator]\n");
            table(
                &mut text,
                &[
                    ("recipient", number(&operator.recipient)),
                    ("endpoint", Some(quote(&operator.endpoint))),
                    (
                        "tls_pubkey_hex",
                        operator.tls_pubkey_hex.as_deref().map(quote),
                    ),
                ],
            );
        }
        text.push_str("\n[channel]\n");
        table(
            &mut text,
            &[
                (
                    "expected_manifest_hash",
                    Some(quote(&self.channel.expected_manifest_hash)),
                ),
                ("max_msg_bytes", number(&self.channel.max_msg_bytes)),
            ],
        );
        for member in &self.channel.nodes {
            text.push_str("\n[[channel.nodes]]\n");
            table(
                &mut text,
                &[
                    ("node_id", number(&member.node_id)),
                    ("signing_pubkey", Some(quote(&member.signing_pubkey))),
                    ("channel_pubkey", Some(quote(&member.channel_pubkey))),
                    (
                        "channel_endorsement",
                        Some(quote(if unsigned {
                            ""
                        } else {
                            &member.channel_endorsement
                        })),
                    ),
                    ("endpoints", Some(array(&member.endpoints))),
                ],
            );
        }
        text
    }

    /// Apply the shared checks to the configuration in either ceremony phase.
    pub fn validate(&self, endorsed: bool) -> Result<(Manifest, CheckedManifest), String> {
        let manifest = self.manifest()?;
        let checked = manifest.validate(endorsed)?;
        if !endorsed
            && self
                .channel
                .nodes
                .iter()
                .any(|node| !node.channel_endorsement.is_empty())
        {
            return Err("the unsigned configuration carries an endorsement".into());
        }
        if !self.allowlist.iter().eq(manifest
            .hot_allowlist
            .iter()
            .chain([&manifest.escape_descriptor]))
        {
            return Err("configuration allowlist differs from the manifest".into());
        }
        Ok((manifest, checked))
    }
}

/// Write one `key = value` line for each value that is present.
fn table(text: &mut String, entries: &[(&str, Option<String>)]) {
    for (key, value) in entries {
        if let Some(value) = value {
            writeln!(text, "{key} = {value}").expect("write to a string");
        }
    }
}

/// Check the configuration against the manifest for its phase (MAN-35).
pub fn check_configuration(
    text: &str,
    manifest: &Manifest,
    endorsed: bool,
) -> Result<(GuardianConfig, CheckedManifest), String> {
    let config = GuardianConfig::parse(text)?;
    let (derived, checked) = config.validate(endorsed)?;
    if derived.json() != manifest.json() {
        return Err("configuration differs from the manifest".into());
    }
    Ok((config, checked))
}
