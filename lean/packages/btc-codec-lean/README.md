# btc-codec-lean

A shared Bitcoin wire codec for Lean 4.37.1. The library uses only the Lean
distribution, with no Mathlib, external Lake packages or foreign code. It
provides canonical framing, transaction parsing, BIP-143 signing bytes,
pure Lean SHA-256 and script-specific dust policy.

## Getting started

```sh
nix develop --no-update-lock-file --command bash tools/check-all.sh
```

Inside the development shell, run `lake build` and import `BtcCodec`.

```lean
import BtcCodec
open BtcCodec

#eval parseCompactSize [0xfd, 0xfd, 0x00, 42]  -- some (253, [42])
#eval dustThreshold (0 :: 20 :: List.replicate 20 0)  -- 294
#check parseTx_serializeSegwit
#check parseTx_canonical
#check bip143_all_signed_fields
```

## Wire conventions and proof boundaries

- [Bytes](BtcCodec/Bytes.lean) combines [little-endian fields](BtcCodec/LittleEndian.lean)
  with [CompactSize](BtcCodec/CompactSize.lean). Prefix parsers return the unconsumed
  suffix. Check width bounds before encoding. Fixed fields retain the low bytes.
- [Transactions](BtcCodec/Tx.lean) use txids in wire order and unsigned bit
  patterns for version and amount. `parseTx` consumes the entire buffer and
  reserves a zero input count for the witness marker. Use nonempty input lists
  for round trips. Witness framing requires one stack per input and at least
  one nonempty stack. An empty witness list selects legacy framing.
  Legacy serialization strips witnesses, so full equality requires equal
  witness lists. The txid theorem recovers just the four serialized fields.
- [Canonical parsing](BtcCodec/Canonical.lean) proves the converse of the round
  trips. `parseTx_canonical` shows that accepted bytes are the `serializeSegwit`
  bytes of the well-formed result. `parseTx_eq_some_iff` shows that `parseTx`
  accepts exactly those bytes for transactions with an input, so by
  `parseTx_injective` no transaction has a second accepted encoding. The same
  holds for CompactSize, scripts, inputs, outputs and witness stacks.
  `parseTx_empty_inputs_counterexample` shows why the input condition is needed.
- [BIP-143](BtcCodec/Bip143.lean) accepts the raw scriptCode after applying the
  executed code separator rule. It supplies the length prefix. Check the input
  index before signing. An invalid index produces an empty preimage.
  For SIGHASH_ALL, `bip143_all_signed_fields` recovers outpoints, sequences,
  outputs, version, lock time, the selected outpoint and sequence, scriptCode
  and value from equal preimages given digest width and three pairwise
  collision exclusions. Apply a fourth exclusion to start from equal digests.
  The two full-input corollaries require `Tx.Unsigned` because BIP-143 omits
  scriptSig. See `bip143_scriptSig_counterexample` for a checked example.
- [SHA-256](BtcCodec/Sha256.lean) has proved digest widths and executable
  vector checks. The BIP-143 results express their hash assumptions as
  pairwise implications for the byte strings each comparison uses.
- [Dust](BtcCodec/Dust.lean) follows Bitcoin Core's
  [output and spend sizes](https://github.com/bitcoin/bitcoin/blob/HEAD/src/policy/policy.cpp)
  and [upward fee rounding](https://github.com/bitcoin/bitcoin/blob/HEAD/src/policy/feerate.cpp).
  Rates are satoshis per 1,000 virtual bytes. The default is 3,000.
  `aboveDust` additionally requires a positive amount, including for OP_RETURN.

## Verification and interchange

[The gate](tools/check-all.sh) replays both executable import trees in fresh
kernels. [The audit](BtcCodec/AxiomAudit.lean) uses the installed Lean
elaborator to inspect transitive declaration dependencies.
It permits only propext, Classical.choice and Quot.sound. The gate compares
the exported file byte for byte, independently rehashes signing preimages
with Python and runs [isolated mutation controls](tools/check_controls.py).
The parser mutants must fail the vectors and also break the canonical parsing
proof.

```sh
lake exe axiom-audit
lake exe codec-vectors
lake exe codec-vectors --export-json vectors/golden-vectors.json
```

[Golden vectors](vectors/golden-vectors.json) form a JSON array tagged by
`type`. Binary fields use lowercase hex in wire order. Parse numbers as exact
unsigned integers through the full 64-bit range. A null CompactSize value
or false transaction validity means rejection. [Fixtures](BtcCodec/Vectors.lean)
include the public-domain [BIP-143 examples](https://github.com/bitcoin/bips/blob/HEAD/bip-0143.mediawiki).
Signing digests use hash output order.

Licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE) at your option.
