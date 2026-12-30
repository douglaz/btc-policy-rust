//! The validator before a signer (`OPR-20`): the whole group of one `request.json`, against the sealed set of
//! the machine that it runs on, without a key and without a network.

use super::{artifact_json, read_ceremony, read_public_file, CheckedManifest, Manifest};
use policy_btc::rev5::Rules;
use policy_btc::signer::{Group, Policy, Stage};
use serde::Deserialize;
use std::path::Path;

/// The largest request: 64 MiB of previous transactions in base64, with room for the rest.
const REQUEST_LIMIT: usize = 96 << 20;

/// What the user is asked to authorize. There is no third arm.
#[derive(Deserialize)]
#[serde(rename_all = "lowercase", deny_unknown_fields)]
enum Authorization {
    Spend {
        wallet_id: String,
        spend: String,
        escape: String,
    },
    Refresh {
        wallet_id: String,
        refresh: String,
    },
}

impl Manifest {
    /// What the sealed values allow a group to do.
    pub fn policy<'a>(&'a self, checked: &'a CheckedManifest) -> Policy<'a> {
        Policy {
            rules: Rules {
                vault: &checked.vault.script,
                hot: &checked.hot,
                escape: &checked.escape,
            },
            hot_max_per_tx: self.hot_max_per_tx,
            refresh_max_feerate: self.refresh_max_feerate,
        }
    }
}

/// Check the group as a signer must before its first signature, and return the display of `OPR-29`.
pub fn validate_request(sealed: &Path, request: &Path) -> Result<String, String> {
    let manifest = read_ceremony(sealed)?;
    let checked = manifest.validate(true)?;
    let policy = manifest.policy(&checked);
    let named = |reason: String| format!("{}: {reason}", request.display());
    let text = read_public_file(request, REQUEST_LIMIT).map_err(named)?;
    let (wallet, group) = match artifact_json(&text).map_err(named)? {
        Authorization::Spend { wallet_id, spend, escape } => {
            (wallet_id, Group::spend(spend.as_bytes(), escape.as_bytes(), &policy, Stage::Unsigned))
        }
        Authorization::Refresh { wallet_id, refresh } => {
            (wallet_id, Group::refresh(refresh.as_bytes(), &policy, Stage::Unsigned))
        }
    };
    if wallet != manifest.wallet_id {
        return Err(named("it is a request of another vault".into()));
    }
    Ok(group?.display(&checked.wallet, &checked.vault.script, &manifest.network))
}
