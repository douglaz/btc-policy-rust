# Security policy

This experimental Bitcoin soft vault is intended for regtest. Keep real funds
outside the test ceremonies. The baseline binaries refuse mainnet and revision-five
guardian startup requires the explicit `--pilot-mainnet` flag for Bitcoin mainnet.

## The baseline guardian is an insecure demonstration

`btc-policy-node-rs` without `--v2` runs the older baseline guardian. It refuses to
start without `--insecure-demo` and then prints a warning. Use it to look at the
policy transitions, never to guard a coin. It does not protect against its caller:

- **The class.** The caller says whether a spend is Hot, Escape or Refresh. The
  allowlist and the Hot limits apply only to what the caller calls Hot.
- **The digest.** The caller supplies the digest to sign. The guardian does not
  compare it with the outputs that it checked.
- **The time.** The caller supplies the time, also through `/tick`. A later time ends
  the hold and empties the Hot window.
- **The Duress PIN is visible.** `/healthz` reports the armed state, and a hold that
  ends before the duress delay gives a signature only under the Normal PIN.
- **Public secrets.** Without `--seed-file` its keys come from a constant in the source
  code. Without `--config` its PINs are constants too, even with a seed file.
- **Rollback.** Its log detects changed and partly written records. It does not
  detect a log that was deleted or cut between two records. Records written after
  such a cut reuse the keystream of the removed ones.

## Scope

- The [formal core](docs/formal-core.md) describes the Lean 4 state machines,
  the audited theorems, and their premises. The C11 bridge hands each transition
  to one FFI owner thread. Lean receives discrete PIN verdicts.
- Guardian keys and PIN verifiers are held in memory. The revision-five guardian
  uses a single-use configuration generation and refuses to resume a used
  generation. It keeps no log of its decisions. The baseline guardian's WAL is
  encrypted and authenticated. Its replay
  detects invalid records and partial-record truncation. Detecting rollback to
  a complete authenticated prefix requires a separately trusted head.
- Revision-five routable links use TLS 1.3 with manifest-bound roles. See the
  [transport guide](docs/revision-five-transport.md) for access rules.
- The SILENCE theorem covers discrete Lean observations under its premises.
  The pre-horizon checks in the loopback suites exercise observable behavior.
  Timing across hosts and the effects of local scheduling are outside that proof.

The [trust boundary](docs/trust-boundary.md) lists the components relied on by
the running guardian.
