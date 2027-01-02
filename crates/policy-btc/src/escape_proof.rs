//! The challenge for the keys of the escape wallet (`OPR-92`): a transaction that looks like a spend of that wallet
//! and spends nothing. The keys stay on their own devices, and their signatures show that they can spend what an
//! Escape pays once the locks of the descriptor have passed.

use crate::destination::{Condition, Key, Wallet};
use crate::psbt::PsbtV0;
use crate::recovery::CHALLENGE;
use crate::rev5::{display_prev, hex_bytes};
use crate::signer::reason;
use crate::tx::{BitcoinTx, TxInput, SIGHASH_ALL};
use policy_crypto::rev5::verify;
use policy_ffi::TxOut;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

/// The sequence of a challenge for a descriptor without a relative lock. It leaves the lock time in force.
const NO_LOCK: u32 = 0xffff_fffe;

/// The escape wallet of a vault.
pub struct EscapeWallet {
    wallet: Wallet,
    last: u32,
}

/// What a signed challenge shows.
pub struct Proof {
    pub txid: String,
    /// When the challenge was made.
    pub made: u64,
    /// The fingerprint of each key that signed.
    pub signers: Vec<String>,
    /// Whether a key signed and these keys can spend once the locks have passed.
    pub enough: bool,
}

/// One challenge and the public key of each key expression in its script.
struct Challenge {
    psbt: PsbtV0,
    tx: BitcoinTx,
    script: Vec<u8>,
    points: Vec<[u8; 33]>,
}

impl EscapeWallet {
    /// Nothing for a descriptor that is not `wsh`: this challenge has no form for it.
    pub fn read(descriptor: &str, mainnet: bool, last: u32) -> Result<Option<Self>, String> {
        // The manifest of a loaded set has passed the same reader, so its text begins with the function.
        if !descriptor.starts_with("wsh(") {
            return Ok(None);
        }
        let wallet = Wallet::read(descriptor, mainnet)?;
        Ok(Some(Self { wallet, last }))
    }

    /// A challenge made at `stamp`. `nonce` is fresh and random, takes the place of a transaction id and picks the
    /// address.
    pub fn challenge(&self, nonce: [u8; 32], stamp: u32) -> Result<PsbtV0, String> {
        self.make(nonce, stamp).map(|made| made.psbt)
    }

    fn make(&self, nonce: [u8; 32], stamp: u32) -> Result<Challenge, String> {
        let pick = u32::from_be_bytes(nonce[..4].try_into().expect("four bytes"));
        let index = u64::from(pick) % (u64::from(self.last) + 1);
        let index = u32::try_from(index).expect("at most the last index");
        let children = self.wallet.keys.iter().map(|key| key.child_at(index));
        let (points, fields): (Vec<_>, Vec<_>) = children.collect::<Result<Vec<_>, _>>()?.into_iter().unzip();
        let script = self.wallet.witness_script(&points)?.ok_or("the escape descriptor is not wsh")?;
        let script_pubkey = [&[0, 32], &Sha256::digest(&script)[..]].concat();
        let pays = |amount| TxOut {
            amount,
            script_pubkey: script_pubkey.clone(),
        };
        let sequence = self.wallet.waits().into_iter().max().unwrap_or(NO_LOCK);
        let input = TxInput::from_display_txid_hex(&hex::encode(nonce), 0, sequence).map_err(|err| err.to_string())?;
        let tx = BitcoinTx::new_v2(vec![input], vec![pays(CHALLENGE.1)], stamp);
        let mut psbt = PsbtV0::from_unsigned_tx(&tx);
        let input = &mut psbt.inputs[0];
        input.witness_utxo = Some(pays(CHALLENGE.0));
        input.sighash_type = Some(SIGHASH_ALL);
        input.witness_script = Some(script.clone());
        input.derivations = points.iter().map(|point| point.to_vec()).zip(fields).collect();
        Ok(Challenge {
            psbt,
            tx,
            script,
            points,
        })
    }

    /// Read a signed challenge. It must be the very transaction that `challenge` makes for this wallet.
    pub fn prove(&self, file: &[u8]) -> Result<Proof, String> {
        let psbt = PsbtV0::read_artifact(file).map_err(reason)?;
        let tx = BitcoinTx::deserialize_unsigned(&psbt.unsigned_tx_bytes).map_err(reason)?;
        let ([input], [given]) = (&tx.inputs[..], &psbt.inputs[..]) else {
            return Err("an escape challenge has one input".into());
        };
        let made = self.make(hex_bytes(&display_prev(input))?, tx.locktime)?;
        if made.psbt.unsigned_tx_bytes != psbt.unsigned_tx_bytes {
            return Err("it is not an escape challenge of this vault".into());
        }
        if given.non_witness_utxo.is_some() {
            return Err("its input has a previous transaction, and an escape challenge spends no coin".into());
        }
        if given.witness_utxo != made.psbt.inputs[0].witness_utxo {
            return Err("its input states another coin than an escape challenge".into());
        }
        if given.witness_script.as_ref().is_some_and(|script| *script != made.script) {
            return Err("its witness script is not that of the escape wallet".into());
        }
        let digest = made.tx.bip143_sighash(0, &made.script, CHALLENGE.0, SIGHASH_ALL);
        let digest = digest.map_err(|err| err.to_string())?;
        let signed = |point: &[u8; 33]| {
            let parts = given.partial_sigs.get(point).and_then(|signature| signature.split_last());
            parts.is_some_and(|(kind, der)| u32::from(*kind) == SIGHASH_ALL && verify(point, &digest, der))
        };
        let keys = self.wallet.keys.iter().zip(&made.points);
        let signed: Vec<&Key> = keys.filter(|(_, point)| signed(point)).map(|(key, _)| key).collect();
        let names: BTreeSet<_> = signed.iter().map(|key| key.origin.map(hex::encode).unwrap_or_default()).collect();
        Ok(Proof {
            txid: tx.txid_display_hex(),
            made: tx.locktime.into(),
            signers: names.into_iter().collect(),
            // The locks will have passed. A signature shows nothing about the secret of a hash.
            enough: !signed.is_empty()
                && self.wallet.open(|key| signed.contains(&key), |condition| !matches!(condition, Condition::Hash)),
        })
    }
}
