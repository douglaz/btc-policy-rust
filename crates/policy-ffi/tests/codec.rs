//! The shared Lean codec through the bridge: dust thresholds and BIP-143 digests.

use policy_ffi::{bip143_digest, dust_threshold};

#[test]
fn chn19_script_specific_dust_thresholds() {
    let script = |head: &[u8], length: usize, tail: &[u8]| [head, &vec![0x11; length], tail].concat();
    for (name, script, threshold) in [
        ("P2WPKH", script(&[0x00, 0x14], 20, &[]), 294),
        ("P2WSH", script(&[0x00, 0x20], 32, &[]), 330),
        ("P2TR", script(&[0x51, 0x20], 32, &[]), 330),
        ("P2SH", script(&[0xa9, 0x14], 20, &[0x87]), 540),
        ("P2PKH", script(&[0x76, 0xa9, 0x14], 20, &[0x88, 0xac]), 546),
        ("OP_RETURN", script(&[0x6a, 0x04], 4, &[]), 0),
    ] {
        assert_eq!(dust_threshold(&script).unwrap(), threshold, "{name}");
    }
}

#[test]
fn bip143_golden_vectors_via_lean_ffi() {
    // Official BIP-143 P2WPKH vector
    let p2wpkh_tx = hex::decode(
        "0100000002fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f0000000000eeffffffef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a0100000000ffffffff02202cb206000000001976a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac9093510d000000001976a9143bde42dbee7e4dbe6a21b2d50ce2f0167faa815988ac11000000",
    )
    .unwrap();
    let p2wpkh_script_code =
        hex::decode("76a9141d0f172a0ecb48aee1be1f2687d2963ae33f71a188ac").unwrap();
    let got_p2wpkh = bip143_digest(&p2wpkh_tx, 1, &p2wpkh_script_code, 600_000_000, 1).unwrap();
    assert_eq!(
        hex::encode(got_p2wpkh),
        "c37af31116d1b27caf68aae9e3ac82f1477929014d5b917657d0eb49478cb670"
    );

    // Official BIP-143 P2WSH vector (SIGHASH_SINGLE)
    let p2wsh_tx = hex::decode(
        "0100000002fe3dc9208094f3ffd12645477b3dc56f60ec4fa8e6f5d67c565d1c6b9216b36e0000000000ffffffff0815cf020f013ed6cf91d29f4202e8a58726b1ac6c79da47c23d1bee0a6925f80000000000ffffffff0100f2052a010000001976a914a30741f8145e5acadf23f751864167f32e0963f788ac00000000",
    )
    .unwrap();
    let p2wsh_script_code = hex::decode(
        "21026dccc749adc2a9d0d89497ac511f760f45c47dc5ed9cf352a58ac706453880aeadab210255a9626aebf5e29c0e6538428ba0d1dcf6ca98ffdf086aa8ced5e0d0215ea465ac",
    )
    .unwrap();
    let got_p2wsh = bip143_digest(&p2wsh_tx, 1, &p2wsh_script_code, 4_900_000_000, 3).unwrap();
    assert_eq!(
        hex::encode(got_p2wsh),
        "82dde6e4f1e94d02c2b7ad03d2115d691f48d064e9d52f58194a6637e4194391"
    );
}
