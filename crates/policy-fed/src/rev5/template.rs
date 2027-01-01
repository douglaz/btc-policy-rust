//! The one text of a configuration template (`WIR-15`) and the check of a template (`MAN-35`).

use super::{
    array, endpoint, quote, routable_listen_addr, GuardianConfig, Manifest, OPERATOR_PLACEHOLDER,
    READ_PLACEHOLDER, RPC_PLACEHOLDER,
};
use std::fmt::Write;

impl GuardianConfig {
    /// The canonical text for these values.
    pub fn render(&self) -> String {
        self.text(false)
    }

    /// The canonical text of the unsigned template for these values: all but what may differ between
    /// the template that a guardian endorsed and the configuration that it starts on (`MAN-36`).
    pub fn unsigned_template(&self) -> String {
        self.text(true)
    }

    fn text(&self, unsigned: bool) -> String {
        let own = |value, blank| quote(if unsigned { blank } else { value });
        let mut text = String::from(
            "# btc-policy-node configuration template. It holds no secret.\n\
             # Replace each REPLACE-ON-THE-GUARDIAN value on the guardian.\n",
        );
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
            ("listen_port", number(&self.listen_port)),
            ("listen_addr", self.listen_addr.as_deref().map(quote)),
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
        text.push_str("\n[chain_backend]\n");
        table(
            &mut text,
            &[
                ("rpc_addr", Some(quote(&self.chain_backend.rpc_addr))),
                ("auth", Some(own(&self.chain_backend.auth, RPC_PLACEHOLDER))),
            ],
        );
        if let Some(auth) = &self.read_auth {
            text.push_str("\n[read_auth]\n");
            table(
                &mut text,
                &[("bearer_hex", Some(own(&auth.bearer_hex, READ_PLACEHOLDER)))],
            );
        }
        if let Some(operator) = &self.escape_operator {
            text.push_str("\n[escape_operator]\n");
            table(
                &mut text,
                &[
                    ("recipient", number(&operator.recipient)),
                    ("endpoint", Some(quote(&operator.endpoint))),
                    (
                        "credential_hex",
                        Some(own(&operator.credential_hex, OPERATOR_PLACEHOLDER)),
                    ),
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
                ("node_id", number(&self.channel.node_id)),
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
                        Some(own(&member.channel_endorsement, "")),
                    ),
                    ("endpoints", Some(array(&member.endpoints))),
                ],
            );
        }
        text
    }

    /// Whether every credential key still holds its placeholder.
    pub fn is_public_template(&self) -> bool {
        self.chain_backend.auth == RPC_PLACEHOLDER
            && self
                .read_auth
                .as_ref()
                .is_none_or(|entry| entry.bearer_hex == READ_PLACEHOLDER)
            && self
                .escape_operator
                .as_ref()
                .is_none_or(|entry| entry.credential_hex == OPERATOR_PLACEHOLDER)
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

/// Check the template of node `id` against a manifest that has passed `Manifest::validate`. The
/// members' endorsements are compared too, so an unsigned template needs the unsigned manifest.
pub fn check_template(text: &str, manifest: &Manifest, id: u16) -> Result<(), String> {
    let config = GuardianConfig::parse(text)?;
    if !config.is_public_template() {
        return Err("template holds a value in place of a credential placeholder".into());
    }
    if config.render() != text {
        return Err("template is not in its canonical text".into());
    }
    let (loopback, port) = manifest
        .nodes
        .get(usize::from(id))
        .and_then(|member| member.transport_endpoints.first())
        .and_then(|first| endpoint(first))
        .ok_or("template names no member of the manifest")?;
    let allowed = manifest
        .hot_allowlist
        .iter()
        .chain([&manifest.escape_descriptor]);
    // The derived manifest sorts its allowlist and drops the escape descriptor, so the
    // template's own list is compared as written.
    if config.channel.node_id != id
        || config.listen_port != port
        || !config.allowlist.iter().eq(allowed)
        || config.manifest()?.json() != manifest.json()
    {
        return Err("template differs from the manifest".into());
    }
    config.backend()?;
    if loopback && (config.read_auth.is_some() || config.listen_addr.is_some()) {
        return Err("listen_addr and read_auth need routable endpoints".into());
    }
    if config
        .listen_addr
        .as_deref()
        .is_some_and(|addr| routable_listen_addr(addr, port).is_none())
    {
        return Err("listen_addr must name a permitted bind address with the listen port".into());
    }
    if let Some(table) = &config.escape_operator {
        config.operator_key(table)?;
    }
    Ok(())
}
