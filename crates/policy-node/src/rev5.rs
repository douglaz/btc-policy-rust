mod http;
mod log;
mod runtime;
mod setup;
mod transport;

use policy_crypto::rev5::{child_mac, Key, Pins};
use policy_fed::rev5::setup::Bundle;
use std::io::{self, Write};

struct Keys {
    signing: Key,
    channel: Key,
}

impl Keys {
    /// Only the signing and channel keys are left of what was drawn (MAN-17).
    fn generate(draw: impl FnMut() -> Result<Key, String>) -> Result<(Self, Bundle), String> {
        let (signing, parent) = Key::guardian(draw, child_mac)?;
        let channel = signing.channel_key()?;
        let bundle = Bundle {
            parent_pubkey: hex::encode(parent),
            signing_pubkey: hex::encode(signing.public_key()),
            channel_pubkey: hex::encode(channel.public_key()),
        };
        Ok((Self { signing, channel }, bundle))
    }
}

struct Held {
    signing: Key,
    channel: Key,
    pins: Pins,
}

pub const USAGE: &str = "\
Usage: btc-policy-node-rs --v2 --help
       btc-policy-node-rs --v2 --endpoint HOST:PORT [--endpoint HOST:PORT ...]
         --chain-backend IP:PORT [--listen-addr IP:PORT] [--escape-credential]
         [--pilot-mainnet] [--allow-weak-kdf]
Standard input: the Bitcoin Core user:password, then the escape credential if announced.";

pub fn main(args: &[String]) -> u8 {
    if args == ["--help"] {
        let _ = writeln!(io::stdout(), "{USAGE}");
        return 0;
    }
    let host = match setup::Host::parse(args) {
        Ok(host) => host,
        Err(error) => {
            let _ = writeln!(io::stderr(), "{error}\n{USAGE}");
            return 2;
        }
    };
    match setup::run(host) {
        Ok(_) => 0,
        Err(error) => {
            let _ = writeln!(io::stderr(), "{error}");
            if error.contains("locked memory") { 128 } else { 1 }
        }
    }
}
