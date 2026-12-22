import PolicyCore
import PolicyProofs.EscapeFreezeProofs

namespace PolicyProofs

open PolicyCore

/-- Freeze preserves Poison fail-closed irreversibility. -/
theorem law2_freeze_poison_irreversible
    (st : NodeState) (txid : List UInt8) (v : PinVerdict) (now : Nat) (hp : st.poisoned = true) :
    (stepFreeze st txid v now).state.poisoned = true := by
  simp [stepFreeze, hp]

/-- Freeze preserves Lockdown irreversibility. -/
theorem law2_freeze_lockdown_irreversible
    (st : NodeState) (txid : List UInt8) (v : PinVerdict) (now : Nat) (hl : st.lockedDown = true) :
    (stepFreeze st txid v now).state.lockedDown = true := by
  dsimp only [stepFreeze]
  by_cases hp : st.poisoned = true
  · simp [hp, hl]
  · simp [hp, hl]

/-- Law 4 (Freeze Budget Non-Refund): Freezing/canceling a held spend NEVER refunds or
    amplifies the remaining Hot velocity budget during the rolling window. -/
theorem law4_freeze_never_amplifies_hot_budget
    (st : NodeState) (txid : List UInt8) (v : PinVerdict) (now : Nat) :
    remainingHotBudget (stepFreeze st txid v now).state now = remainingHotBudget st now := by
  dsimp only [stepFreeze]
  by_cases h1 : st.poisoned = true; · rw [if_pos h1]
  rw [if_neg h1]
  by_cases h2 : st.lockedDown = true; · rw [if_pos h2]
  rw [if_neg h2]
  by_cases h3 : (v == .invalid) = true; · rw [if_pos h3]
  rw [if_neg h3]
  rfl

/-- Lockdown Escape never mutates node state (preserving `lockedDown`, `armed`, `poisoned`, `hotLedger`). -/
theorem law2_lockdown_escape_preserves_state
    (st : NodeState) (dp : DestinationPolicy) (txid : List UInt8)
    (outs : List BtcCodec.TxOut) (fee : Nat) (now : Nat) :
    (stepLockdownEscape st dp txid outs fee now).state = st := by
  dsimp only [stepLockdownEscape]
  by_cases h1 : st.poisoned = true; · rw [if_pos h1]
  rw [if_neg h1]
  by_cases h2 : (!st.lockedDown) = true; · rw [if_pos h2]
  rw [if_neg h2]
  by_cases h3 : st.policy.maxFeeSats < fee; · rw [if_pos h3]
  rw [if_neg h3]
  by_cases h4 : (outs.isEmpty || !outputsAllowed dp .escape outs) = true; · rw [if_pos h4]
  rw [if_neg h4]
  by_cases h5 : (!allAboveDust st.policy.dustRelayFee outs) = true; · rw [if_pos h5]
  rw [if_neg h5]

/-- Allowlist membership soundness for Hot spends: when a non-empty allowlist is configured,
    `outputsAllowed dp .hot outs = true` implies EVERY output's script is in `dp.allowlist`. -/
theorem law4_outputsAllowed_hot_mem
    (dp : DestinationPolicy) (outs : List BtcCodec.TxOut)
    (hne : dp.allowlist.isEmpty = false)
    (h : outputsAllowed dp .hot outs = true) :
    ∀ o ∈ outs, dp.allowlist.contains o.scriptPubKey = true := by
  dsimp only [outputsAllowed] at h
  simp only [hne, Bool.false_or, List.all_eq_true] at h
  exact h

/-- Escape destination binding soundness: `outputsAllowed dp .escape outs = true` implies
    `dp.escapeScript` is non-empty AND EVERY output pays `dp.escapeScript` exactly. -/
theorem law4_outputsAllowed_escape_mem
    (dp : DestinationPolicy) (outs : List BtcCodec.TxOut)
    (h : outputsAllowed dp .escape outs = true) :
    dp.escapeScript.isEmpty = false ∧ ∀ o ∈ outs, o.scriptPubKey = dp.escapeScript := by
  dsimp only [outputsAllowed] at h
  simp only [Bool.and_eq_true, Bool.not_eq_true', List.all_eq_true, beq_iff_eq] at h
  exact h

end PolicyProofs
