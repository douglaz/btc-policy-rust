#![forbid(unsafe_code)]

//! `escape-cpfp`: an Escape sweep and its fee-bumping child, planned from the arguments alone.

use crate::OperatorError;
use policy_btc::escape::{build_cpfp_child, build_escape_sweep};
use policy_btc::tx::{BitcoinTx, TxInput};

#[derive(Debug, Clone)]
pub struct SpendInputRef {
    pub txid_display_hex: String,
    pub vout: u32,
    pub amount_sats: u64,
}

/// Build an Escape sweep + optional CPFP child fee-bump transaction bounded by `--max-child-fee`.
pub fn plan_escape_with_optional_cpfp(
    input: &SpendInputRef,
    cold_script_pubkey: Vec<u8>,
    parent_fee_sats: u64,
    max_parent_fee_sats: u64,
    cpfp_child_fee_sats: Option<u64>,
    max_child_fee_sats: u64,
) -> Result<(BitcoinTx, Option<BitcoinTx>), OperatorError> {
    let tx_inp = TxInput::from_display_txid_hex(&input.txid_display_hex, input.vout, 0xffff_fffd)
        .map_err(|e| OperatorError::InvalidCeremony(e.to_string()))?;
    let parent = build_escape_sweep(
        vec![(tx_inp, input.amount_sats)],
        cold_script_pubkey.clone(),
        parent_fee_sats,
        max_parent_fee_sats,
    )
    .map_err(|e| OperatorError::InvalidCeremony(e.to_string()))?;

    let child = match cpfp_child_fee_sats {
        Some(cfee) => {
            let c = build_cpfp_child(
                &parent.tx.txid_display_hex(),
                0,
                parent.sweep_amount_sats,
                cold_script_pubkey,
                cfee,
                max_child_fee_sats,
            )
            .map_err(|e| OperatorError::InvalidCeremony(e.to_string()))?;
            Some(c.tx)
        }
        None => None,
    };
    Ok((parent.tx, child))
}
