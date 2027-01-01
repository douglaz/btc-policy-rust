# Security policy

This experimental Bitcoin soft vault is intended for regtest. Keep real funds
outside the test ceremonies. The guardian requires the explicit `--pilot-mainnet` flag for
Bitcoin mainnet.

## Scope

- The [formal core](docs/formal-core.md) describes the Lean 4 state machine,
  the audited theorems, and their premises. The C11 bridge hands each transition
  to one FFI owner thread. Lean receives discrete PIN verdicts.
- Guardian keys and PIN verifiers are held in locked memory. Other secrets are not, so
  [swap and hibernation stay off](docs/trust-boundary.md#memory-that-is-locked).
  Each guardian accepts one start through the coordinator. Its configuration,
  signing keys and Lockdown latch live only in that process. Keep pairing codes
  private and compare the check code on every guardian before entering either PIN.
- Revision-five routable links use TLS 1.3 with manifest-bound roles. See the
  [transport guide](docs/revision-five-transport.md) for access rules.
- The silence theorems cover discrete Lean observations under their premises.
  The pre-horizon checks in the loopback suites exercise observable behavior.
  Timing across hosts and the effects of local scheduling are outside that proof.

The [trust boundary](docs/trust-boundary.md) lists the components relied on by
the running guardian.
