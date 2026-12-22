#![forbid(unsafe_code)]

//! Protocol v2 Escape Sweep & CPFP Child Fee-Bump Builder (`--max-child-fee` parity).
//!
//! Enforces Bitcoin Core script-specific dust thresholds via verified Lean `BtcCodec`
//! and strict fee caps on both parent Escape sweeps and CPFP child fee-bump transactions.

use crate::tx::{BitcoinTx, TxInput};
use crate::BtcError;
use policy_ffi::{dust_threshold, TxOut};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EscapeSweepPlan {
    pub tx: BitcoinTx,
    pub total_input_sats: u64,
    pub sweep_amount_sats: u64,
    pub fee_sats: u64,
}

/// Build an Escape transaction sweeping one or more vault UTXOs to the pre-committed cold script.
pub fn build_escape_sweep(
    inputs: Vec<(TxInput, u64)>,
    destination_script_pubkey: Vec<u8>,
    fee_sats: u64,
    max_fee_sats: u64,
) -> Result<EscapeSweepPlan, BtcError> {
    if inputs.is_empty() {
        return Err(BtcError::Protocol("escape sweep requires at least one input".into()));
    }
    if fee_sats > max_fee_sats {
        return Err(BtcError::Protocol(format!(
            "escape fee {fee_sats} exceeds cap {max_fee_sats}"
        )));
    }
    let mut total_in = 0u64;
    let mut tx_inputs = Vec::with_capacity(inputs.len());
    for (inp, val) in inputs {
        total_in = total_in
            .checked_add(val)
            .ok_or_else(|| BtcError::Protocol("escape input sum overflow".into()))?;
        tx_inputs.push(inp);
    }
    let sweep_amount = total_in
        .checked_sub(fee_sats)
        .ok_or_else(|| BtcError::Protocol("escape fee exceeds total inputs".into()))?;

    let floor =
        dust_threshold(&destination_script_pubkey).map_err(|e| BtcError::Ffi(e.to_string()))?;
    if sweep_amount < floor {
        return Err(BtcError::Protocol(format!(
            "escape sweep output {sweep_amount} below Core dust floor {floor}"
        )));
    }

    let tx = BitcoinTx::new_v2(
        tx_inputs,
        vec![TxOut {
            amount: sweep_amount,
            script_pubkey: destination_script_pubkey,
        }],
        0,
    );
    Ok(EscapeSweepPlan {
        tx,
        total_input_sats: total_in,
        sweep_amount_sats: sweep_amount,
        fee_sats,
    })
}

/// Build a CPFP child fee-bump transaction spending the Escape output, bounded by `--max-child-fee`.
pub fn build_cpfp_child(
    parent_txid_display_hex: &str,
    parent_vout: u32,
    parent_output_sats: u64,
    destination_script_pubkey: Vec<u8>,
    child_fee_sats: u64,
    max_child_fee_sats: u64,
) -> Result<EscapeSweepPlan, BtcError> {
    if child_fee_sats > max_child_fee_sats {
        return Err(BtcError::Protocol(format!(
            "CPFP child fee {child_fee_sats} exceeds --max-child-fee {max_child_fee_sats}"
        )));
    }
    let inp = TxInput::from_display_txid_hex(parent_txid_display_hex, parent_vout, 0xffff_fffd)?;
    build_escape_sweep(
        vec![(inp, parent_output_sats)],
        destination_script_pubkey,
        child_fee_sats,
        max_child_fee_sats,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escape_and_cpfp_enforce_max_child_fee_and_dust() {
        let mut p2wpkh = vec![0x00, 0x14];
        p2wpkh.extend_from_slice(&[0x77; 20]);

        let inp = TxInput::from_display_txid_hex(&"cc".repeat(32), 0, 0xffff_fffd).unwrap();
        let parent = build_escape_sweep(vec![(inp, 50_000)], p2wpkh.clone(), 1_000, 5_000).unwrap();
        assert_eq!(parent.sweep_amount_sats, 49_000);

        // Child fee exceeding --max-child-fee MUST fail!
        assert!(build_cpfp_child(
            &parent.tx.txid_display_hex(),
            0,
            parent.sweep_amount_sats,
            p2wpkh.clone(),
            2_500,
            2_000,
        )
        .is_err());

        // Valid CPFP child succeeds and stays above P2WPKH dust floor (294 sats)
        let child = build_cpfp_child(
            &parent.tx.txid_display_hex(),
            0,
            parent.sweep_amount_sats,
            p2wpkh,
            1_500,
            2_000,
        )
        .unwrap();
        assert_eq!(child.sweep_amount_sats, 47_500);
        assert_eq!(child.fee_sats, 1_500);
    }
}
