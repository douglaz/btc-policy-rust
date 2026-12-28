# Trust boundary

Lean 4 checks properties of the policy transitions. The two guardians have
separate transitions and separate theorems. The [formal core](formal-core.md)
lists them.

- **Shared.** Dust thresholds, transaction parsing and BIP-143 preimages.
- **Baseline guardian, an insecure demonstration.** Hot budget and reorg accounting,
  pre-horizon observations, Lockdown and quorum. These theorems take the class, the
  digest and the time from the caller, so they do not show that the running
  baseline guardian protects a vault.
- **Revision-five guardian.** The `revision5_*` theorems cover what one guardian's
  state does with the inputs that Rust passes in:
  - *Hot window.* Over any run of steps the booked charges stay within the window
    limit. An accepted Hot spend books its whole charge. Such an acceptance drops the
    charges whose monotonic window and wall expiry are both past. Any step can refund a
    charge before that, but only one that this guardian never exposed, whose expiry the
    clock has passed and whose spend has left the registry.
    The amount of the charge and both clock readings come from Rust.
  - *Signing.* A release answer proves a due row of that commitment. When Rust reports
    a resident transaction, it also proves that a Refresh replaces a Refresh of the same
    ordered coins with a higher fee. It refuses no other commitment, and no state
    releases both a Hot spend or a Refresh and an Escape. That one coin confirms once
    is Bitcoin's rule and no theorem here.
  - *Silence.* A clock advance before the cutoff gives the same answer armed or
    unarmed, and the refusal of a Refresh does not read the arm. The answers to
    whole request sequences under both PINs are tested, not proved.
  - *Lockdown and Escape.* Lockdown is final, an armed guardian releases no Hot spend,
    an Escape needs Lockdown, is released only inside its window and stays due until that
    closes, the row of a selected Escape lives that long, every row leaves by its own
    times, and an armed cutoff never moves later at a holder decision. Lockdown can come
    before the window opens, when the clock ran ahead and was corrected.
    How the cutoff is computed is tested, not proved.
  - *Admission.* Which outcomes are relayed, stored and repeated.

  No theorem covers reorganizations, that an unused charge is refunded in the end, the
  threshold of the federation, or two revision-five guardians together.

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
