# Security policy

This experimental Bitcoin soft vault is intended for regtest. Keep real funds
outside the test ceremonies. The legacy binaries refuse mainnet and revision-five
guardian startup requires the explicit `--pilot-mainnet` flag for Bitcoin mainnet.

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
