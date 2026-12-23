mod manifest;
mod object;
pub mod operator;
pub mod tls;
pub mod wire;

pub use manifest::*;
pub use object::unique_map;

pub const REVISION: u32 = 5;
pub const MAX_BODY: usize = 1_048_576;

pub fn frame(output: &mut Vec<u8>, bytes: &[u8]) {
    output.extend((bytes.len() as u32).to_le_bytes());
    output.extend_from_slice(bytes);
}
