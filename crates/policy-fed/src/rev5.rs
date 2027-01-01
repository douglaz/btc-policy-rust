mod artifact;
mod health;
mod manifest;
mod object;
pub mod operator;
pub mod socket;
pub mod setup;
mod configuration;
pub mod tls;
mod validate;
mod wallet_policy;
pub mod wire;

pub use artifact::*;
pub use health::*;
pub use manifest::*;
pub use configuration::check_configuration;
pub use validate::validate_request;
pub use wallet_policy::*;

pub const REVISION: u32 = 5;
pub const MAX_BODY: usize = 1_048_576;

pub fn frame(output: &mut Vec<u8>, bytes: &[u8]) {
    output.extend((bytes.len() as u32).to_le_bytes());
    output.extend_from_slice(bytes);
}
