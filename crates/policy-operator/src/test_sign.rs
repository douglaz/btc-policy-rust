#![forbid(unsafe_code)]

//! Operator `test-sign` dry-run pre-validator (`Operator/TestSign.lean` parity).
//! Runs SPN-26 fee-before-dust, Core script-specific dust via Lean `BtcCodec`, and
//! Lean `PolicyEngine::speculative_step` without mutating state or contacting guardians.

use crate::prevalidate_spend_request;
use policy_ffi::{Action, PinVerdict, PolicyConfig, PolicyEngine, Refusal, TxClass, TxOut};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestSignReport {
    pub would_accept: bool,
    pub refusal: Refusal,
    pub outflow_sats: u64,
    pub fee_sats: u64,
    pub remaining_hot_budget: u64,
}

/// Dry-run a spend request against `policy` inside a fresh verified Lean `PolicyEngine`.
pub fn dry_run_test_sign(
    policy: &PolicyConfig,
    txid: Vec<u8>,
    tx_class: TxClass,
    outputs: Vec<TxOut>,
    fee_sats: u64,
    now: u64,
) -> Result<TestSignReport, String> {
    let outflow_sats = match prevalidate_spend_request(policy, &outputs, fee_sats) {
        Ok(sum) => sum,
        Err(crate::OperatorError::FeeExceedsCap { .. }) => {
            return Ok(TestSignReport {
                would_accept: false,
                refusal: Refusal::FeeCapExceeded,
                outflow_sats: outputs.iter().map(|o| o.amount).sum(),
                fee_sats,
                remaining_hot_budget: policy.hot_max_window,
            });
        }
        Err(crate::OperatorError::DustOutput { .. }) => {
            return Ok(TestSignReport {
                would_accept: false,
                refusal: Refusal::DustOutput,
                outflow_sats: outputs.iter().map(|o| o.amount).sum(),
                fee_sats,
                remaining_hot_budget: policy.hot_max_window,
            });
        }
        Err(e) => return Err(e.to_string()),
    };

    let engine = PolicyEngine::new(*policy).map_err(|e| e.to_string())?;
    let reply = engine
        .speculative_step(&Action::SignRequest {
            txid,
            tx_class,
            outputs,
            fee: fee_sats,
            verdict: PinVerdict::Normal,
            now,
        })
        .map_err(|e| e.to_string())?;

    Ok(TestSignReport {
        would_accept: reply.obs.accepted,
        refusal: reply.obs.refusal,
        outflow_sats,
        fee_sats,
        remaining_hot_budget: reply.obs.remaining_hot_budget,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sign_catches_fee_cap_dust_and_hot_per_tx() {
        let policy = PolicyConfig {
            hot_max_tx: 50_000,
            hot_max_window: 100_000,
            hot_window_secs: 3_600,
            max_fee_sats: 5_000,
            hold_secs: 600,
            duress_delay_secs: 1_800,
            dust_relay_fee: 3_000,
        };
        let p2wpkh = [vec![0x00, 0x14], vec![0x42u8; 20]].concat();

        // Dual fault (fee > cap AND dust) -> SPN-26 FeeCapExceeded
        let r1 = dry_run_test_sign(
            &policy,
            vec![1u8; 32],
            TxClass::Hot,
            vec![TxOut {
                amount: 100,
                script_pubkey: p2wpkh.clone(),
            }],
            6_000,
            1000,
        )
        .unwrap();
        assert!(!r1.would_accept);
        assert_eq!(r1.refusal, Refusal::FeeCapExceeded);

        // Over per-tx Hot cap -> HotPerTxExceeded
        let r2 = dry_run_test_sign(
            &policy,
            vec![2u8; 32],
            TxClass::Hot,
            vec![TxOut {
                amount: 50_000,
                script_pubkey: p2wpkh.clone(),
            }],
            500,
            1000,
        )
        .unwrap();
        assert!(!r2.would_accept);
        assert_eq!(r2.refusal, Refusal::HotPerTxExceeded);

        // Valid spend -> accepted
        let r3 = dry_run_test_sign(
            &policy,
            vec![3u8; 32],
            TxClass::Hot,
            vec![TxOut {
                amount: 20_000,
                script_pubkey: p2wpkh,
            }],
            500,
            1000,
        )
        .unwrap();
        assert!(r3.would_accept);
        assert_eq!(r3.remaining_hot_budget, 79_500);
    }
}
