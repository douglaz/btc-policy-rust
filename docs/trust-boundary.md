# Trust boundary

Lean 4 checks properties of the policy transitions, including Hot budget and
reorg accounting, pre-horizon observations, Lockdown, quorum, dust, and
BIP-143 preimage construction. The [formal core](formal-core.md) lists the
theorems and describes their scope.

The native runtime supplies the evidence those transitions consume. Trust in
end-to-end operation includes the following components.

- The Lean compiler and runtime, C11 wire bridge, and Rust FFI owner thread.
- Rust PSBT and manifest parsing, transaction assembly, guardian scheduling,
  key and PIN custody, TLS and authorization, and the baseline
  guardian's WAL persistence.
- Bitcoin Core for chain, prevout, and mempool observations and for transaction
  validation. The Rust runtime uses these observations when asking Lean to
  authorize release.
- The operating system, random number generator, file permissions, and guardian
  operator. A revision-five configuration generation is single-use and
  signing keys are per enrollment.

Pre-horizon timing and wire behavior are tested by the integration suites.
Read the [security policy](../SECURITY.md) for deployment limits.
