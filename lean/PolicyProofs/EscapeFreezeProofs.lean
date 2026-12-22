import PolicyCore
import PolicyProofs.SafetyProofs
import PolicyProofs.SilenceProofs

namespace PolicyProofs

open PolicyCore

private theorem pendingShapeEq_filter_txid {ps qs : List PendingSpend} (txid : List UInt8)
    (h : PendingShapeEq ps qs) :
    PendingShapeEq (ps.filter fun p => !(p.txid == txid)) (qs.filter fun q => !(q.txid == txid)) := by
  induction ps generalizing qs with
  | nil =>
      cases qs with
      | nil => trivial
      | cons _ _ => exact False.elim h
  | cons p ps ih =>
      cases qs with
      | nil => exact False.elim h
      | cons q qs =>
          rcases h with ⟨htx, hcls, hout, hfee, hadm, hrel, hrest⟩
          dsimp only [List.filter]
          rw [htx]
          cases !(q.txid == txid) with
          | false => exact ih hrest
          | true => exact ⟨htx, hcls, hout, hfee, hadm, hrel, ih hrest⟩

/-- Freeze NEVER emits any signing authority effects (including Hot). -/
theorem law2_freeze_zero_effects (st : NodeState) (txid : List UInt8) (v : PinVerdict) (now : Nat) :
    (stepFreeze st txid v now).effects = [] := by
  dsimp only [stepFreeze]
  by_cases h1 : st.poisoned = true; · rw [if_pos h1]
  rw [if_neg h1]
  by_cases h2 : st.lockedDown = true; · rw [if_pos h2]
  rw [if_neg h2]
  by_cases h3 : (v == .invalid) = true; · rw [if_pos h3]
  rw [if_neg h3]

/-- Freeze preserves Armed duress irreversibility. -/
theorem law2_freeze_armed_irreversible
    (st : NodeState) (txid : List UInt8) (v : PinVerdict) (now : Nat) (ha : st.armed = true) :
    (stepFreeze st txid v now).state.armed = true := by
  dsimp only [stepFreeze]
  by_cases h1 : st.poisoned = true; · rw [if_pos h1]; exact ha
  rw [if_neg h1]
  by_cases h2 : st.lockedDown = true; · rw [if_pos h2]; exact ha
  rw [if_neg h2]
  by_cases h3 : (v == .invalid) = true; · rw [if_pos h3]; exact ha
  rw [if_neg h3]
  simp [ha]

/-- Law 1 (Freeze Pre-Horizon SILENCE): Twin states executing `stepFreeze` under swapped
    Normal/Duress PINs emit byte-identical `PublicObs` and preserve `TwinState`. -/
theorem law1_freeze_pre_horizon_silence
    {a b : NodeState} (htwin : TwinState a b)
    (txid : List UInt8) (v : PinVerdict) (now : Nat) :
    (stepFreeze a txid v now).obs = (stepFreeze b txid (swapVerdict v) now).obs ∧
    TwinState (stepFreeze a txid v now).state (stepFreeze b txid (swapVerdict v) now).state := by
  have hinv : (swapVerdict v == .invalid) = (v == .invalid) := by
    cases v <;> rfl
  have hrem : remainingHotBudget a now = remainingHotBudget b now := by
    simp [remainingHotBudget, htwin.policyEq, htwin.ledgerEq]
  have hlen : a.pending.length = b.pending.length := PendingShapeEq.length_eq htwin.pendingEq
  dsimp only [stepFreeze]
  simp only [htwin.notPoisonA, htwin.notPoisonB, htwin.notLockA, htwin.notLockB,
    Bool.false_eq_true, ↓reduceIte, hinv]
  by_cases h3 : (v == .invalid) = true
  · simp only [h3, ↓reduceIte]
    exact ⟨by simp [hrem, hlen], htwin⟩
  · simp only [h3, ↓reduceIte]
    have hfilt := pendingShapeEq_filter_txid txid htwin.pendingEq
    have hflen := PendingShapeEq.length_eq hfilt
    refine ⟨?_, ?_⟩
    · simp [remainingHotBudget, htwin.policyEq, htwin.ledgerEq, hflen]
    · exact
        { policyEq := htwin.policyEq
          notPoisonA := htwin.notPoisonA
          notPoisonB := htwin.notPoisonB
          notLockA := htwin.notLockA
          notLockB := htwin.notLockB
          heightEq := htwin.heightEq
          ledgerEq := htwin.ledgerEq
          pendingEq := hfilt }

/-- Lockdown Escape NEVER emits a Hot signing authorization. -/
theorem law2_lockdown_escape_never_authorizes_hot
    (st : NodeState) (dp : DestinationPolicy) (txid : List UInt8)
    (outs : List BtcCodec.TxOut) (fee : Nat) (now : Nat) :
    ∀ e ∈ (stepLockdownEscape st dp txid outs fee now).effects, isHotAuth e = false := by
  dsimp only [stepLockdownEscape]
  by_cases h1 : st.poisoned = true; · rw [if_pos h1]; intro e he; cases he
  rw [if_neg h1]
  by_cases h2 : (!st.lockedDown) = true; · rw [if_pos h2]; intro e he; cases he
  rw [if_neg h2]
  by_cases h3 : st.policy.maxFeeSats < fee; · rw [if_pos h3]; intro e he; cases he
  rw [if_neg h3]
  by_cases h4 : (outs.isEmpty || !outputsAllowed dp .escape outs) = true
  · rw [if_pos h4]; intro e he; cases he
  rw [if_neg h4]
  by_cases h5 : (!allAboveDust st.policy.dustRelayFee outs) = true
  · rw [if_pos h5]; intro e he; cases he
  rw [if_neg h5]
  intro e he
  cases he with
  | head => rfl
  | tail _ htl => cases htl

/-- Poisoned nodes NEVER emit any Escape authorization under Lockdown Escape. -/
theorem law2_lockdown_escape_poison_blocked
    (st : NodeState) (dp : DestinationPolicy) (txid : List UInt8)
    (outs : List BtcCodec.TxOut) (fee : Nat) (now : Nat) (hp : st.poisoned = true) :
    (stepLockdownEscape st dp txid outs fee now).effects = [] := by
  simp [stepLockdownEscape, hp]

/-- Whenever Lockdown Escape accepts, every output pays the committed `escapeScript`,
    meets Bitcoin Core script-specific dust, and obeys `maxFeeSats`. -/
theorem law4_escape_admit_respects_script_fee_and_dust
    (st : NodeState) (dp : DestinationPolicy) (txid : List UInt8)
    (outs : List BtcCodec.TxOut) (fee : Nat) (now : Nat)
    (hacc : (stepLockdownEscape st dp txid outs fee now).obs.accepted = true) :
    fee ≤ st.policy.maxFeeSats ∧
    outputsAllowed dp .escape outs = true ∧
    allAboveDust st.policy.dustRelayFee outs = true := by
  dsimp only [stepLockdownEscape] at hacc
  by_cases h1 : st.poisoned = true; · rw [if_pos h1] at hacc; cases hacc
  rw [if_neg h1] at hacc
  by_cases h2 : (!st.lockedDown) = true; · rw [if_pos h2] at hacc; cases hacc
  rw [if_neg h2] at hacc
  by_cases h3 : st.policy.maxFeeSats < fee; · rw [if_pos h3] at hacc; cases hacc
  rw [if_neg h3] at hacc
  by_cases h4 : (outs.isEmpty || !outputsAllowed dp .escape outs) = true
  · rw [if_pos h4] at hacc; cases hacc
  rw [if_neg h4] at hacc
  by_cases h5 : (!allAboveDust st.policy.dustRelayFee outs) = true
  · rw [if_pos h5] at hacc; cases hacc
  have hallow : outputsAllowed dp .escape outs = true := by
    cases ha : outputsAllowed dp .escape outs
    · exfalso; apply h4; simp [ha]
    · rfl
  have hdust : allAboveDust st.policy.dustRelayFee outs = true := by
    cases hd : allAboveDust st.policy.dustRelayFee outs
    · exfalso; apply h5; simp [hd]
    · rfl
  exact ⟨Nat.not_lt.mp h3, hallow, hdust⟩

end PolicyProofs
