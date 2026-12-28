# Formal Core (`lean/`)

The verified policy kernel lives under `lean/` with zero Mathlib dependencies:

- `PolicyCore/Revision5.lean`: the guardian calls this kernel for admission, replay checks, holder quorum, Lockdown, and signing eligibility.
- `PolicyCore/Recovery.lean`: `recoverySequenceMatchesLock`, the BIP-68 check of a lock in blocks, which `recover-plan` uses. A vault's own Recovery lock counts time, and this check refuses it.
- `packages/btc-codec-lean/`: SegWit/legacy wire codec, BIP-143 preimages, and Bitcoin Core's script-specific dust thresholds.

## Audited Theorem Inventory (50 Required Theorems)

`lake exe policy-audit` enforces that all 50 required theorems are present and depend strictly on standard Lean axioms (`propext`, `Classical.choice`, `Quot.sound` — zero `sorryAx`, zero `Lean.ofReduceBool`), and `lake env leanchecker --fresh` independently replays `PolicyProofs` and `PolicyFfi`:

- **Codec:** `dust_*_exact` (5 script types), `dust_op_return_zero`, `bip143_all_signed_fields`, `parseTx_serializeSegwit` and `parseCompactSize_encodeCompactSize`.
- **Recovery check:** `recoverySequenceMatchesLock_sound`, `recovery_lock_rejects_disable_bit`, `recovery_lock_rejects_time_bit` and `exhibit_csv_144_accepts_and_rejects`.
- **Guardian:** 36 theorems named `revision5_*`, described below, and `exhibit_repeated_decisions_keep_no_old_row`.

## Proof boundary

The `revision5_*` theorems cover:

- the observation returned by a policy clock advance before the cutoff `T`,
  whatever `T` either node holds, and that no refusal of a Refresh reads the arm;
- Refresh subordination under either PIN;
- sticky Lockdown, the armed Hot gate and the Escape Lockdown gate, and that no
  state releases both a Hot spend or a Refresh and an Escape;
- what a release answer proves: the commitment is its own row, it is due, and a
  resident transaction it replaces is a Refresh of the same ordered coins at a
  lower fee. A release changes no state, so it cannot refuse a later one;
- the Hot window: a step books a charge only for an accepted Hot spend, drops a
  charge only when its monotonic window and its wall expiry are both past, or when
  it was never exposed, has expired and its spend has left the registry, and
  keeps the sum of the booked charges within the limit over any run of steps;
- that a corrected clock is followed down to the high-water of the pruned nonces,
  and that no clock step makes a pruned nonce valid again;
- that an armed `T` never moves later at a holder decision, that the row of a
  selected Escape lives until its window closes in every state that a run of steps
  reaches, and that later decisions of other pairs keep no row;
- that a corrected clock takes back neither the Lockdown nor the close of a Hot
  window that the ratchet has reached;
- that the verdict on a node channel envelope reads none of the policy's clocks, and
  that judging one moves none of them. No theorem covers the other direction: that
  no policy step reads or moves the channel's freshness clock;
- that settlement ends a Hot spend and a Refresh, that nothing of an Escape is
  released or exported before its window opens at `T`, whatever has latched
  Lockdown, and that only the close of its window ends an Escape.

Their premises concern the state and inputs passed into Lean. They do not show
how `T` is computed, that the resident transaction Rust reports is the one in
the mempool, or that two guardians agree. Rust supplies chain evidence, validates
transactions and signatures, marks what a settled transaction defeats, and
implements transport, scheduling, persistence and broadcast. The mixed
regression tests exercise those components together.
