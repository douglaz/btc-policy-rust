//! The Recovery spend of a vault (`CHN-10`, `OPR-72`, `OPR-73`): its composition, its signing
//! artifact, and the checks that turn two recovery signatures an input into a final transaction.

use crate::inventory::{created_output, split_outpoint};
use crate::psbt::PsbtV0;
use crate::rev5::{display_prev, Vault};
use crate::tx::{push_compact_size, BitcoinTx, TxInput, SIGHASH_ALL};
use crate::BtcError;
use policy_crypto::rev5::verify;
use policy_ffi::TxOut;
use std::collections::BTreeSet;
use std::rc::Rc;

/// The largest transaction that Bitcoin Core relays, in virtual bytes.
pub const LARGEST: u64 = 100_000;

/// One coin to recover, with its whole creating transaction.
pub struct Funds {
    pub point: String,
    pub amount: u64,
    pub parent: Rc<Vec<u8>>,
}

impl Vault {
    /// The seconds that a coin's lock lasts (`OPR-62`).
    pub fn recovery_wait(&self) -> u64 {
        u64::from(self.recovery_lock & 0xffff) * 512
    }

    /// The most weight of one input's witness: the count, the dummy, two signatures, the empty
    /// selector and the script.
    fn recovery_witness(&self) -> usize {
        1 + 1 + 2 * 73 + 1 + 3 + self.script.witness_script.len()
    }

    /// The largest virtual size, after signing, of a payment from so many coins to this script. This
    /// is `CHN-34`'s formula with the witness of the Recovery branch.
    pub fn recovery_size(&self, coins: usize, to: &[u8]) -> u64 {
        let compact = |count: usize| {
            let mut bytes = Vec::new();
            push_compact_size(&mut bytes, count as u64);
            bytes.len()
        };
        let input = 32 + 4 + 1 + 4;
        let output = 8 + compact(to.len()) + to.len();
        let legacy = 4 + compact(coins) + coins * input + 1 + output + 4;
        (4 * legacy + 2 + coins * self.recovery_witness() + 3) as u64 / 4
    }

    /// What one input costs at this rate, rounded up.
    pub fn recovery_input_cost(&self, rate: u64) -> u64 {
        let weight = 4 * (32 + 4 + 1 + 4) + self.recovery_witness();
        rate.saturating_mul(weight as u64).div_ceil(4)
    }

    /// What so many coins that hold these funds pay to this script, and the fee.
    pub fn recovery_payment(
        &self,
        coins: usize,
        funds: u64,
        to: &[u8],
        rate: u64,
    ) -> Result<(TxOut, u64), String> {
        let size = self.recovery_size(coins, to);
        if size > LARGEST {
            return Err(format!(
                "a Recovery of {coins} coins can take {size} vB, and the network relays {LARGEST} at most"
            ));
        }
        let fee = rate.checked_mul(size).ok_or("the fee overflows")?;
        let payment = TxOut {
            amount: funds.saturating_sub(fee),
            script_pubkey: to.to_vec(),
        };
        if !above_dust(&payment)? {
            return Err(format!(
                "the coins hold {funds} sat: too little for a fee of {fee} sat and a payment above dust"
            ));
        }
        Ok((payment, fee))
    }

    /// One payment of everything these coins hold, less a fee at this rate. Returns the unsigned
    /// artifact with the payment and the fee.
    pub fn compose_recovery(
        &self,
        coins: &[Funds],
        to: &[u8],
        rate: u64,
    ) -> Result<(PsbtV0, BitcoinTx, u64), String> {
        let mut funds: u64 = 0;
        let mut inputs = Vec::with_capacity(coins.len());
        for coin in coins {
            let (txid, vout) = split_outpoint(&coin.point).ok_or("invalid outpoint")?;
            let input = TxInput::from_display_txid_hex(txid, vout, self.recovery_lock);
            inputs.push(input.map_err(|err| err.to_string())?);
            funds = funds.checked_add(coin.amount).ok_or("the coins overflow")?;
        }
        let (payment, fee) = self.recovery_payment(coins.len(), funds, to, rate)?;
        let tx = BitcoinTx::new_v2(inputs, vec![payment], 0);
        let mut psbt = PsbtV0::from_unsigned_tx(&tx);
        for (input, coin) in psbt.inputs.iter_mut().zip(coins) {
            input.non_witness_utxo = Some(coin.parent.to_vec());
            input.witness_utxo = Some(TxOut {
                amount: coin.amount,
                script_pubkey: self.script.script_pubkey.clone(),
            });
            input.sighash_type = Some(SIGHASH_ALL);
            input.witness_script = Some(self.script.witness_script.clone());
        }
        Ok((psbt, tx, fee))
    }

    /// Read a signed artifact. It must be a Recovery of this vault and nothing else: every input has
    /// the sealed lock, its whole creating transaction and two valid recovery signatures. The caller
    /// still compares the coins with the chain.
    pub fn finalize_recovery(&self, file: &[u8]) -> Result<SignedRecovery, String> {
        let psbt = PsbtV0::read_recovery(file).map_err(|err| err.to_string())?;
        let mut tx = BitcoinTx::deserialize_unsigned(&psbt.unsigned_tx_bytes)
            .map_err(|err| err.to_string())?;
        if tx.version != 2 || tx.locktime != 0 {
            return Err("a Recovery has version 2 and no lock time of its own".into());
        }
        if tx.outputs.len() != 1 {
            return Err("a Recovery makes one payment and nothing else".into());
        }
        if self.recovery_size(tx.inputs.len(), &tx.outputs[0].script_pubkey) > LARGEST {
            return Err("the transaction is too large for the network to relay".into());
        }
        if !above_dust(&tx.outputs[0])? {
            return Err("the payment is below its dust threshold".into());
        }
        let (mut coins, mut seen, mut funds) = (Vec::new(), BTreeSet::new(), 0u64);
        for (index, (input, given)) in tx.inputs.iter().zip(&psbt.inputs).enumerate() {
            let refused = |reason: &str| format!("input {index}: {reason}");
            if input.sequence != self.recovery_lock {
                return Err(refused("its sequence is not the lock of this vault"));
            }
            let txid = display_prev(input);
            let point = format!("{txid}:{}", input.prev_vout);
            if !seen.insert(point.clone()) {
                return Err(refused("it spends the same coin as another input"));
            }
            let parent = given.non_witness_utxo.as_ref().ok_or_else(|| {
                refused("the previous transaction is missing, which a Recovery artifact carries")
            })?;
            let (coin, _) = created_output(parent, &txid, input.prev_vout)
                .ok_or_else(|| refused("the previous transaction does not make this coin"))?;
            if coin.script_pubkey != self.script.script_pubkey {
                return Err(refused("its coin is not a coin of this vault"));
            }
            if given.witness_utxo.as_ref() != Some(&coin) {
                return Err(refused("its stated amount or script is not the coin's"));
            }
            if given.witness_script.as_ref() != Some(&self.script.witness_script) {
                return Err(refused("its witness script is not the script of this vault"));
            }
            if given.sighash_type.is_some_and(|kind| kind != SIGHASH_ALL) {
                return Err(refused("it asks for signatures that do not cover the whole payment"));
            }
            funds = funds.checked_add(coin.amount).ok_or("the coins overflow")?;
            coins.push((point, coin.amount));
        }
        let fee = tx.fee_sats(funds).map_err(|_| "the payment is above what the coins hold")?;
        let mut witnesses = Vec::new();
        for (index, (given, (_, amount))) in psbt.inputs.iter().zip(&coins).enumerate() {
            let script = &self.script.witness_script;
            let digest = tx
                .bip143_sighash(index as u32, script, *amount, SIGHASH_ALL)
                .map_err(|err| err.to_string())?;
            let present: Vec<_> = self
                .recovery_keys
                .iter()
                .filter_map(|key| Some((key, given.partial_sigs.get(key)?)))
                .collect();
            let valid = present.iter().filter(|(key, signature)| {
                signature.split_last().is_some_and(|(kind, der)| {
                    u32::from(*kind) == SIGHASH_ALL && verify(*key, &digest, der)
                })
            });
            // The descriptor's order, which `OP_CHECKMULTISIG` needs.
            let mut chosen: Vec<_> = valid.map(|(_, signature)| signature.to_vec()).collect();
            if chosen.len() < 2 {
                return Err(format!(
                    "input {index}: {} valid recovery signatures of {} present, and Recovery needs 2",
                    chosen.len(),
                    present.len()
                ));
            }
            chosen.truncate(2);
            let mut witness = vec![vec![]];
            witness.append(&mut chosen);
            // The empty selector takes the Recovery branch (`CHN-9`).
            witness.extend([vec![], script.clone()]);
            witnesses.push(witness);
        }
        for (input, witness) in tx.inputs.iter_mut().zip(witnesses) {
            input.witness = witness;
        }
        Ok(SignedRecovery { tx, coins, fee })
    }
}

/// `CHN-19`. A check that cannot run is not a payment that is too small.
fn above_dust(payment: &TxOut) -> Result<bool, String> {
    match BitcoinTx::new_v2(vec![], vec![payment.clone()], 0).validate_outputs_above_dust() {
        Err(BtcError::Ffi(reason)) => Err(format!("the dust check cannot run: {reason}")),
        checked => Ok(checked.is_ok()),
    }
}

#[derive(Debug)]
pub struct SignedRecovery {
    pub tx: BitcoinTx,
    /// The outpoint and the amount of each input, as its previous transaction states them.
    pub coins: Vec<(String, u64)>,
    pub fee: u64,
}
