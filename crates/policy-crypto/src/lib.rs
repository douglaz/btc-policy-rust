#![forbid(unsafe_code)]

//! Keys, signatures and the constant-work Argon2id check of the PINs.
//!
//! Raw PIN bytes and signing keys never cross the bridge into the Lean runtime.

use argon2::{Algorithm, Argon2, Block, Params, Version};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

fn stretch_pin(
    params: Params,
    password: &[u8],
    salt: &[u8],
) -> Result<Zeroizing<[u8; 32]>, argon2::Error> {
    let mut memory = Zeroizing::new(Vec::new());
    let blocks = params.block_count();
    memory
        .try_reserve_exact(blocks)
        .map_err(|_| argon2::Error::MemoryTooMuch)?;
    memory.resize(blocks, Block::default());
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut output = Zeroizing::new([0; 32]);
    argon.hash_password_into_with_memory(password, salt, &mut *output, &mut *memory)?;
    Ok(output)
}

/// Run work that handles a secret, then overwrite the stack that it used (`STO-11`). The libraries keep
/// their hash states and scalars there and wipe only some of them. The result must hold no secret.
fn wiped<T>(work: impl FnOnce() -> T) -> T {
    const DEPTH: usize = 128 * 1024;

    #[inline(never)]
    fn below<T>(work: impl FnOnce() -> T) -> T {
        work()
    }

    #[inline(never)]
    fn overwrite() {
        std::hint::black_box(&mut [0u8; DEPTH]).zeroize();
    }

    /// Overwrites after a panic too.
    struct Used;

    impl Drop for Used {
        #[inline(always)]
        fn drop(&mut self) {
            overwrite();
        }
    }

    let _used = Used;
    below(work)
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

#[cfg(test)]
mod copies;
pub mod rev5;
