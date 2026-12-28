# Formal Core (`lean/`)

The verified policy kernel lives under `lean/` with zero Mathlib dependencies:

- `PolicyCore/Types.lean`, `PolicyCore/Machine.lean`: Single-node Protocol v2 state machine (`stepSign`, `stepTick`, `stepReorg`, `stepPoison`).
- `PolicyCore/Federation.lean`: Multi-node `t`-of-`n` broadcast, `NCH-21` fixed 512-byte carrier framing, peer carrier propagation (`applyCarrier`), and BIP-68 CSV recovery check (`recoverySequenceMatchesLock`).
- `PolicyCore/Provenance.lean`, `PolicyCore/Ceremony.lean`, `PolicyCore/EscapeFreeze.lean`: Threshold receipt provenance (`validQuorum`), ceremony bounds & blocking minority, `stepTrace`, `stepFreeze`, destination allowlisting, and post-horizon `stepLockdownEscape`.
- `PolicyCore/Revision5.lean`: The native revision-five guardian calls this kernel for admission, replay checks, holder quorum, Lockdown, and signing eligibility.
- `packages/btc-codec-lean/`: Verified SegWit/legacy wire codec, BIP-143 preimage soundness, and Bitcoin Core script-specific dust kernel.

## Audited Theorem Inventory (95 Required Theorems)

`lake exe policy-audit` enforces that all 95 required theorems are present and depend strictly on standard Lean axioms (`propext`, `Classical.choice`, `Quot.sound` — zero `sorryAx`, zero `Lean.ofReduceBool`), and `lake env leanchecker --fresh` independently replays `PolicyProofs` and `PolicyFfi`:

- **Law 1 (`SILENCE`):** `law1_pre_horizon_step_silence`, `law1_pre_horizon_trace_silence`, `fed_broadcast_pre_horizon_silence`, `fed_trace_pre_horizon_silence`, `law1_freeze_pre_horizon_silence`.
- **Law 2 (`Safety` / Irreversibility):** `law2_poison_irreversible`, `law2_poison_no_effects`, `law2_lockdown_irreversible`, `law2_armed_irreversible`, `law2_armed_never_authorizes_hot`, `fed_armed_monotone`, `fed_duress_blocks_hot_quorum`, `fed_trace_duress_blocks_hot_quorum_forever`, `fed_applyCarrier_poison_inert`, `fed_applyCarrier_armed_monotone`, `fed_applyCarrier_all_armed_monotone`, `trace_poison_irreversible_and_zero_effects`, `trace_armed_never_authorizes_hot`, `law2_freeze_zero_effects`, `law2_freeze_armed_irreversible`, `law2_lockdown_escape_never_authorizes_hot`, `law2_lockdown_escape_poison_blocked`.
- **Law 3 (`Threshold Provenance & Ceremony`):** `law3_quorum_empty_false`, `law3_quorum_requires_t_receipts`, `law3_poison_blocks_all_tx_classes`, `ceremony_valid_implies_blocking_minority_blocks`, `recoverySequenceMatchesLock_sound`, `recovery_lock_rejects_disable_bit`, `recovery_lock_rejects_time_bit`.
- **Law 4 (`Budget, Reorg, Dust, SPN-26, Carrier`):** `law4_reorg_never_amplifies_hot_budget`, `law4_hot_admit_respects_caps`, `law4_hot_admit_preserves_window_bound`, `law4_spn26_fee_before_dust`, `fed_reorg_never_amplifies_budget`, `fed_trace_reorg_sequence_never_amplifies_any_node`, `trace_reorg_sequence_never_amplifies_budget`, `trace_sign_sequence_preserves_window_bound`, `fed_carrier_wire_length_constant`, `law4_escape_admit_respects_script_fee_and_dust`, plus `dust_*_exact` (6 script types), `allAboveDust_implies_mem`, `bip143_all_signed_fields`, `parseTx_serializeSegwit`, and `parseCompactSize_encodeCompactSize`.

## Revision-five proof boundary

The revision-five theorems cover:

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
