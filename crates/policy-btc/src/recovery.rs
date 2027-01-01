//! The Recovery spend of a vault (`CHN-10`, `OPR-72`, `OPR-73`): its composition, its signing
//! artifact, and the checks that turn two recovery signatures an input into a final transaction. Also the
//! backup challenge, which has the same shape and spends nothing (`OPR-92`). `escape_proof` has the one for the
//! escape wallet.

use crate::account::Account;
use crate::inventory::split_outpoint;
use crate::psbt::{PsbtInput, PsbtV0};
use crate::rev5::{display_prev, hex_bytes, Vault};
use crate::signer::{input_coin, reason};
use crate::tx::{legacy_size, BitcoinTx, TxInput, SIGHASH_ALL};
use crate::vault_script::VaultScript;
use crate::BtcError;
use policy_crypto::rev5::verify;
use policy_ffi::TxOut;
use std::collections::BTreeSet;
use std::rc::Rc;

/// The largest transaction that Bitcoin Core relays, in virtual bytes.
pub const LARGEST: u64 = 100_000;

/// What the input of a backup challenge states, and what it pays back to the vault. A signature is good for this
/// amount alone, so it moves no coin that holds another.
pub(crate) const CHALLENGE: (u64, u64) = (1_000, 546);

/// What the owner pays for a Recovery.
#[derive(Clone, Copy, Debug)]
pub enum Price {
    /// A rate in sat/vB, for the largest size after signing.
    Rate(u64),
    /// The whole fee in satoshis, whatever the size.
    Whole(u64),
}

impl Price {
    /// The fee of a transaction of this virtual size. One that is too large to count is more than
    /// any coins hold.
    pub fn fee(self, size: u64) -> u64 {
        match self {
            Self::Rate(rate) => rate.saturating_mul(size),
            Self::Whole(fee) => fee,
        }
    }
}

/// The one payment of a Recovery and what it costs.
#[derive(Clone, Debug)]
pub struct Payment {
    pub output: TxOut,
    /// What the coins hold.
    pub funds: u64,
    pub fee: u64,
    /// The largest virtual size after signing, from which every rate is counted.
    pub size: u64,
}

/// One coin to spend, with its whole creating transaction.
#[derive(Clone)]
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
        let legacy = legacy_size(coins, &[to]);
        (4 * legacy + 2 + coins * self.recovery_witness() + 3) as u64 / 4
    }

    /// What each of so many inputs costs: its part of the fee by weight, rounded up.
    pub fn recovery_input_cost(&self, coins: usize, to: &[u8], price: Price) -> u64 {
        let weight = 4 * (32 + 4 + 1 + 4) + self.recovery_witness();
        let size = self.recovery_size(coins, to);
        let cost = u128::from(price.fee(size)) * weight as u128;
        let cost = cost.div_ceil(4 * u128::from(size));
        cost.try_into().unwrap_or(u64::MAX)
    }

    /// What so many coins that hold these funds pay to this script.
    pub fn recovery_payment(
        &self,
        coins: usize,
        funds: u64,
        to: &[u8],
        price: Price,
    ) -> Result<Payment, String> {
        let size = self.recovery_size(coins, to);
        if size > LARGEST {
            return Err(format!(
                "a Recovery of {coins} coins can take {size} vB, and the network relays {LARGEST} at most"
            ));
        }
        let fee = price.fee(size);
        let output = TxOut {
            amount: funds.saturating_sub(fee),
            script_pubkey: to.to_vec(),
        };
        if !above_dust(&output)? {
            return Err(format!(
                "the coins hold {funds} sat: too little for a fee of {fee} sat and a payment above dust. \
                 --fee takes a lower whole fee"
            ));
        }
        Ok(Payment {
            output,
            funds,
            fee,
            size,
        })
    }

    /// One payment of everything these coins hold, less the fee. Returns the unsigned artifact, its
    /// transaction and the payment. Every input names the keys of `signers` for their devices (`OPR-94`).
    pub fn compose_recovery(
        &self,
        coins: &[Funds],
        to: &[u8],
        price: Price,
        signers: &[Account],
    ) -> Result<(PsbtV0, BitcoinTx, Payment), String> {
        let funds = coins.iter().try_fold(0u64, |sum, coin| sum.checked_add(coin.amount));
        let funds = funds.ok_or("the coins overflow")?;
        let payment = self.recovery_payment(coins.len(), funds, to, price)?;
        let outputs = vec![payment.output.clone()];
        let (psbt, tx) = unsigned(&self.script, coins, (self.recovery_lock, 0), outputs, signers)?;
        Ok((psbt, tx, payment))
    }

    /// A challenge for the holders of the recovery keys, made at `stamp` (`OPR-92`). `nonce` is fresh and random,
    /// and takes the place of a transaction id, so no chain output is spent. That is also why there is no
    /// previous transaction to give.
    pub fn challenge(&self, nonce: [u8; 32], stamp: u32, signers: &[Account]) -> Result<(PsbtV0, BitcoinTx), String> {
        let (amount, back) = CHALLENGE;
        let coin = Funds {
            point: format!("{}:0", hex::encode(nonce)),
            amount,
            parent: Rc::default(),
        };
        let output = TxOut {
            amount: back,
            script_pubkey: self.script.script_pubkey.clone(),
        };
        let (mut psbt, tx) = unsigned(&self.script, &[coin], (self.recovery_lock, stamp), vec![output], signers)?;
        psbt.inputs[0].non_witness_utxo = None;
        Ok((psbt, tx))
    }

    /// Read a backup challenge, signed or not. It must be the very transaction that `challenge` makes for this
    /// vault. Its lock time says when it was made. The number is its fee.
    pub fn read_challenge(&self, file: &[u8]) -> Result<(PsbtV0, BitcoinTx, u64), String> {
        let psbt = PsbtV0::read_artifact(file).map_err(reason)?;
        let tx = BitcoinTx::deserialize_unsigned(&psbt.unsigned_tx_bytes).map_err(reason)?;
        let ([input], [given]) = (&tx.inputs[..], &psbt.inputs[..]) else {
            return Err("a backup challenge has one input".into());
        };
        let nonce = hex_bytes(&display_prev(input))?;
        let (made, _) = self.challenge(nonce, tx.locktime, &[])?;
        if made.unsigned_tx_bytes != psbt.unsigned_tx_bytes {
            return Err("it is not a backup challenge of this vault".into());
        }
        if given.non_witness_utxo.is_some() {
            return Err("its input has a previous transaction, and a backup challenge spends no coin".into());
        }
        input_coin(&self.script, input, given, false)?;
        if given.witness_utxo != made.inputs[0].witness_utxo {
            return Err("its input states another amount than a backup challenge".into());
        }
        Ok((psbt, tx, CHALLENGE.0 - CHALLENGE.1))
    }

    /// The places of the recovery keys that signed this challenge.
    pub fn challenged(&self, psbt: &PsbtV0, tx: &BitcoinTx) -> Result<Vec<usize>, String> {
        let valid = self.recovery_signatures(tx, 0, &psbt.inputs[0], CHALLENGE.0)?;
        Ok(valid.into_iter().map(|(place, _)| place).collect())
    }

    /// The valid signatures of the recovery keys on one input, in the order of the descriptor, which
    /// `OP_CHECKMULTISIG` needs. Each has the place of its key.
    fn recovery_signatures(
        &self,
        tx: &BitcoinTx,
        index: usize,
        given: &PsbtInput,
        amount: u64,
    ) -> Result<Vec<(usize, Vec<u8>)>, String> {
        let digest = tx.bip143_sighash(index as u32, &self.script.witness_script, amount, SIGHASH_ALL);
        let digest = digest.map_err(|err| err.to_string())?;
        let present = self.recovery_keys.iter().enumerate();
        let present = present.filter_map(|(place, key)| Some((place, key, given.partial_sigs.get(key)?)));
        let valid = present.filter(|(_, key, signature)| {
            let parts = signature.split_last();
            parts.is_some_and(|(kind, der)| u32::from(*kind) == SIGHASH_ALL && verify(*key, &digest, der))
        });
        Ok(valid.map(|(place, _, signature)| (place, signature.clone())).collect())
    }

    /// Read an artifact, signed or not. It must be a Recovery of this vault and nothing else: every input
    /// has the sealed lock and its whole creating transaction. The caller still compares the coins with
    /// the chain.
    pub fn read_recovery(&self, file: &[u8]) -> Result<(PsbtV0, Recovery), String> {
        let psbt = PsbtV0::read_artifact(file).map_err(reason)?;
        let tx = BitcoinTx::deserialize_unsigned(&psbt.unsigned_tx_bytes).map_err(reason)?;
        if tx.version != 2 || tx.locktime != 0 {
            return Err("a Recovery has version 2 and no lock time of its own".into());
        }
        if tx.outputs.len() != 1 {
            return Err("a Recovery makes one payment and nothing else".into());
        }
        let size = self.recovery_size(tx.inputs.len(), &tx.outputs[0].script_pubkey);
        if size > LARGEST {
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
            let coin = input_coin(&self.script, input, given, true).map_err(refused)?;
            if given.witness_script.is_none() {
                return Err(refused("its witness script is missing"));
            }
            funds = funds.checked_add(coin.amount).ok_or("the coins overflow")?;
            coins.push((point, coin.amount));
        }
        let fee = tx.fee_sats(funds).map_err(|_| "the payment is above what the coins hold")?;
        let payment = Payment {
            output: tx.outputs[0].clone(),
            funds,
            fee,
            size,
        };
        Ok((psbt, Recovery { tx, coins, payment }))
    }

    /// The same for an artifact that has two valid recovery signatures on every input.
    pub fn finalize_recovery(&self, file: &[u8]) -> Result<Recovery, String> {
        let (psbt, mut read) = self.read_recovery(file)?;
        let Recovery { tx, coins, .. } = &mut read;
        let mut witnesses = Vec::new();
        for (index, (given, (_, amount))) in psbt.inputs.iter().zip(&*coins).enumerate() {
            let valid = self.recovery_signatures(tx, index, given, *amount)?;
            let mut chosen: Vec<_> = valid.into_iter().map(|(_, signature)| signature).collect();
            if chosen.len() < 2 {
                let present = self.recovery_keys.iter().filter(|key| given.partial_sigs.contains_key(*key));
                return Err(format!(
                    "input {index}: {} valid recovery signatures of {} present, and Recovery needs 2",
                    chosen.len(),
                    present.count()
                ));
            }
            chosen.truncate(2);
            let mut witness = vec![vec![]];
            witness.append(&mut chosen);
            // The empty selector takes the Recovery branch (`CHN-9`).
            witness.extend([vec![], self.script.witness_script.clone()]);
            witnesses.push(witness);
        }
        for (input, witness) in tx.inputs.iter_mut().zip(witnesses) {
            input.witness = witness;
        }
        Ok(read)
    }
}

/// The artifact that a signer takes (`CHN-18`, `CHN-22`): version 2, these locks, the sequence of every input
/// and the transaction's lock time, and on every input the whole creating transaction, the coin, the vault's
/// script, `SIGHASH_ALL` and the fields for these signers' devices.
pub(crate) fn unsigned(
    vault: &VaultScript,
    coins: &[Funds],
    (sequence, lock_time): (u32, u32),
    outputs: Vec<TxOut>,
    signers: &[Account],
) -> Result<(PsbtV0, BitcoinTx), String> {
    let mut inputs = Vec::with_capacity(coins.len());
    for coin in coins {
        let (txid, vout) = split_outpoint(&coin.point).ok_or("invalid outpoint")?;
        let input = TxInput::from_display_txid_hex(txid, vout, sequence);
        inputs.push(input.map_err(|err| err.to_string())?);
    }
    let tx = BitcoinTx::new_v2(inputs, outputs, lock_time);
    let mut psbt = PsbtV0::from_unsigned_tx(&tx);
    for (input, coin) in psbt.inputs.iter_mut().zip(coins) {
        input.non_witness_utxo = Some(coin.parent.to_vec());
        input.witness_utxo = Some(TxOut {
            amount: coin.amount,
            script_pubkey: vault.script_pubkey.clone(),
        });
        input.sighash_type = Some(SIGHASH_ALL);
        input.witness_script = Some(vault.witness_script.clone());
        input.derivations = signers.iter().map(Account::field).collect();
    }
    Ok((psbt, tx))
}

/// `CHN-19`. A check that cannot run is not a payment that is too small.
fn above_dust(payment: &TxOut) -> Result<bool, String> {
    match BitcoinTx::new_v2(vec![], vec![payment.clone()], 0).validate_outputs_above_dust() {
        Err(BtcError::Ffi(reason)) => Err(format!("the dust check cannot run: {reason}")),
        checked => Ok(checked.is_ok()),
    }
}

/// A Recovery as its artifact gives it. Its transaction is final once it is finalized.
#[derive(Debug)]
pub struct Recovery {
    pub tx: BitcoinTx,
    /// The outpoint and the amount of each input, as its previous transaction states them.
    pub coins: Vec<(String, u64)>,
    pub payment: Payment,
}
