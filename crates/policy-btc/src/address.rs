//! Addresses of the three sealed networks (`MAN-14`), read and written without a backend.

use crate::descriptor::{base58check_decode, base58check_encode, CHECKSUM_CHARSET};

/// The segwit prefix, then the version bytes of P2PKH and P2SH. Signet and regtest share the last
/// two, so a legacy address cannot tell those networks apart.
fn prefixes(network: &str) -> Option<(&'static str, u8, u8)> {
    match network {
        "bitcoin" => Some(("bc", 0, 5)),
        "signet" => Some(("tb", 111, 196)),
        "regtest" => Some(("bcrt", 111, 196)),
        _ => None,
    }
}

/// The output script of an address of this network: P2PKH, P2SH, P2WPKH, P2WSH or P2TR. A later
/// witness program is refused, because no signature protects a coin that is sent to one today.
pub fn script_of(address: &str, network: &str) -> Result<Vec<u8>, String> {
    let foreign = || format!("the address is not a {network} address, or it is mistyped");
    let (prefix, p2pkh, p2sh) = prefixes(network).ok_or("unknown network")?;
    let lower = address.to_ascii_lowercase();
    if let Some(data) = lower
        .strip_prefix(prefix)
        .and_then(|rest| rest.strip_prefix('1'))
    {
        if address != lower && address != address.to_ascii_uppercase() {
            return Err(foreign());
        }
        let (version, program) = segwit_program(prefix, data).ok_or_else(foreign)?;
        let opcode = match (version, program.len()) {
            (0, 20 | 32) => 0,
            (1, 32) => 0x51,
            _ => return Err("the address names a witness program with no known spending rule".into()),
        };
        return Ok([&[opcode, program.len() as u8], &program[..]].concat());
    }
    let payload = base58check_decode(address).map_err(|_| foreign())?;
    match payload.split_first() {
        Some((version, hash)) if hash.len() == 20 && *version == p2pkh => {
            Ok([&[0x76, 0xa9, 20], hash, &[0x88, 0xac]].concat())
        }
        Some((version, hash)) if hash.len() == 20 && *version == p2sh => {
            Ok([&[0xa9, 20], hash, &[0x87]].concat())
        }
        _ => Err(foreign()),
    }
}

/// The address that `script_of` reads back as this script.
pub fn address_of(script: &[u8], network: &str) -> Option<String> {
    let (prefix, p2pkh, p2sh) = prefixes(network)?;
    let legacy = |version, hash: &[u8]| Some(base58check_encode(&[&[version], hash].concat()));
    match script {
        [0x76, 0xa9, 20, hash @ .., 0x88, 0xac] if hash.len() == 20 => legacy(p2pkh, hash),
        [0xa9, 20, hash @ .., 0x87] if hash.len() == 20 => legacy(p2sh, hash),
        [0, 20 | 32, program @ ..] if program.len() == usize::from(script[1]) => {
            segwit_address(prefix, 0, program)
        }
        [0x51, 32, program @ ..] if program.len() == 32 => segwit_address(prefix, 1, program),
        _ => None,
    }
}

/// BIP-173 for version 0 and BIP-350 for every later one.
fn checksum_constant(version: u8) -> u32 {
    if version == 0 {
        1
    } else {
        0x2bc8_30a3
    }
}

fn polymod(prefix: &str, data: &[u8]) -> u32 {
    let high = prefix.bytes().map(|byte| byte >> 5);
    let low = prefix.bytes().map(|byte| byte & 31);
    let values = high.chain([0]).chain(low).chain(data.iter().copied());
    values.fold(1, |sum, value| {
        let top = sum >> 25;
        let next = (sum & 0x01ff_ffff) << 5 ^ u32::from(value);
        [0x3b6a_57b2, 0x2650_8e6d, 0x1ea1_19fa, 0x3d42_33dd, 0x2a14_62b3]
            .iter()
            .enumerate()
            .filter(|(bit, _)| top >> bit & 1 == 1)
            .fold(next, |sum, (_, generator)| sum ^ generator)
    })
}

/// Read groups of `from` bits as groups of `to` bits. Returns the bits left over and their count.
fn regroup(data: &[u8], from: u32, to: u32) -> (Vec<u8>, u32, u32) {
    let (mut out, mut held, mut bits) = (Vec::new(), 0u32, 0);
    for value in data {
        held = held << from | u32::from(*value);
        bits += from;
        while bits >= to {
            bits -= to;
            out.push((held >> bits) as u8);
            held &= (1 << bits) - 1;
        }
    }
    (out, held, bits)
}

fn segwit_program(prefix: &str, data: &str) -> Option<(u8, Vec<u8>)> {
    if prefix.len() + 1 + data.len() > 90 {
        return None;
    }
    let symbol = |byte| CHECKSUM_CHARSET.iter().position(|known| *known == byte);
    let values: Vec<u8> = data
        .bytes()
        .map(|byte| symbol(byte).map(|value| value as u8))
        .collect::<Option<_>>()?;
    let (version, rest) = values.split_first()?;
    let program = &rest[..rest.len().checked_sub(6)?];
    if polymod(prefix, &values) != checksum_constant(*version) {
        return None;
    }
    let (program, padding, bits) = regroup(program, 5, 8);
    (padding == 0 && bits < 5).then_some((*version, program))
}

fn segwit_address(prefix: &str, version: u8, program: &[u8]) -> Option<String> {
    let (mut values, held, bits) = regroup(program, 8, 5);
    values.insert(0, version);
    if bits > 0 {
        values.push((held << (5 - bits)) as u8);
    }
    let unsummed = [&values[..], &[0; 6]].concat();
    let sum = polymod(prefix, &unsummed) ^ checksum_constant(version);
    values.extend((0..6).map(|index| (sum >> (5 * (5 - index)) & 31) as u8));
    let symbols = values.iter();
    let text = symbols.map(|value| char::from(CHECKSUM_CHARSET[usize::from(*value)]));
    Some(format!("{prefix}1{}", text.collect::<String>()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_address_gives_its_script_on_its_own_network_only() {
        // The vectors of BIP-173 and BIP-350, and two published legacy addresses.
        let vectors = [
            ("bitcoin", "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", "0014751e76e8199196d454941c45d1b3a323f1433bd6"),
            ("signet", "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7", "00201863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262"),
            ("bitcoin", "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0", "512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"),
            ("bitcoin", "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2", "76a91477bff20c60e522dfaa3350c39b030a5d004e839a88ac"),
            ("bitcoin", "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy", "a914b472a266d0bd89c13706a4132ccfb16f7c3b9fcb87"),
        ];
        for (network, address, script) in vectors {
            let bytes = script_of(address, network).unwrap();
            assert_eq!(hex::encode(&bytes), script);
            assert_eq!(address_of(&bytes, network).as_deref(), Some(address));
            for other in ["bitcoin", "signet", "regtest"] {
                assert_eq!(script_of(address, other).is_ok(), other == network, "{address} {other}");
            }
        }
        script_of("BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4", "bitcoin").unwrap();
        for wrong in [
            // Mixed case, the other checksum, a changed symbol, a later version and a changed digit.
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3T4",
            "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqh2y7hd",
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5",
            "bc1zw508d6qejxtdg4y5r3zarvaryvaxxpcs",
            "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN3",
            "",
        ] {
            assert!(script_of(wrong, "bitcoin").is_err(), "{wrong}");
        }
    }
}
