import PolicyCore
import PolicyProofs.SafetyProofs
import PolicyProofs.FederationProofs

namespace PolicyProofs

open PolicyCore

private theorem dedupIds_length_le (xs : List Nat) : (dedupIds xs).length ≤ xs.length := by
  induction xs with
  | nil => exact Nat.le_refl 0
  | cons x rest ih =>
      dsimp only [dedupIds, List.length_cons]
      split
      · omega
      · simp only [List.length_cons]; omega

private theorem filterMap_length_le {α β : Type} (f : α → Option β) (xs : List α) :
    (xs.filterMap f).length ≤ xs.length := by
  induction xs with
  | nil => exact Nat.le_refl 0
  | cons x rest ih =>
      dsimp only [List.filterMap, List.length_cons]
      cases f x with
      | none => dsimp only; omega
      | some _ => dsimp only [List.length_cons]; omega

/-- Law 3a (Empty Quorum Impossible): For any threshold `t ≥ 1`, an empty receipt set
    never forms a valid threshold signing quorum. -/
theorem law3_quorum_empty_false
    (threshold : Nat) (known : List Nat) (txid sighash : List UInt8)
    (ht : 1 ≤ threshold) :
    validQuorum threshold known txid sighash [] = false := by
  dsimp only [validQuorum, matchingGuardianIds, List.filterMap, dedupIds, List.length_nil]
  exact decide_eq_false (by omega)

/-- Law 3b (Threshold Provenance Lower Bound): Any valid `t`-of-`n` quorum requires at least
    `t` submitted receipts (duplicate guardian receipts cannot inflate the distinct signer count). -/
theorem law3_quorum_requires_t_receipts
    (threshold : Nat) (known : List Nat) (txid sighash : List UInt8)
    (rs : List SignatureReceipt)
    (hq : validQuorum threshold known txid sighash rs = true) :
    threshold ≤ rs.length := by
  dsimp only [validQuorum, matchingGuardianIds] at hq
  have h1 : threshold ≤ (dedupIds _).length := of_decide_eq_true hq
  have h2 := dedupIds_length_le (rs.filterMap fun r =>
    if known.contains r.guardianId && r.txid == txid && r.sighash == sighash then
      some r.guardianId
    else
      Option.none)
  have h3 := filterMap_length_le (fun r =>
    if known.contains r.guardianId && r.txid == txid && r.sighash == sighash then
      some r.guardianId
    else
      Option.none) rs
  omega

/-- Law 3c (Poison Blocks Every Spend Class): Once poisoned, no transaction class
    (`hot`, `escape`, or `refresh`) can produce any signing effect on sign or tick. -/
theorem law3_poison_blocks_all_tx_classes
    (st : NodeState) (txid : List UInt8) (txClass : TxClass)
    (outputs : List BtcCodec.TxOut) (fee : Nat) (verdict : PinVerdict) (now : Nat)
    (hp : st.poisoned = true) :
    (step st (.signRequest txid txClass outputs fee verdict now)).effects = [] ∧
    (step st (.tick now)).effects = [] := by
  exact ⟨law2_poison_no_effects st _ hp, law2_poison_no_effects st _ hp⟩

/-- Law 4c (Rolling Hot Window Invariant): If active Hot spend is within `hotMaxWindow`,
    then ANY `signRequest` step preserves `activeHotSpend ≤ hotMaxWindow` at wall time `now`. -/
theorem law4_hot_admit_preserves_window_bound
    (st : NodeState) (txid : List UInt8) (txClass : TxClass)
    (outputs : List BtcCodec.TxOut) (fee : Nat) (verdict : PinVerdict) (now : Nat)
    (hbound : activeHotSpend st.policy.hotWindowSecs now st.hotLedger ≤ st.policy.hotMaxWindow) :
    let st' := (step st (.signRequest txid txClass outputs fee verdict now)).state
    activeHotSpend st'.policy.hotWindowSecs now st'.hotLedger ≤ st'.policy.hotMaxWindow := by
  dsimp only [step, stepSign]
  by_cases h1 : st.poisoned = true; · rw [if_pos h1]; exact hbound
  rw [if_neg h1]
  by_cases h2 : st.lockedDown = true; · rw [if_pos h2]; exact hbound
  rw [if_neg h2]
  by_cases h3 : (verdict == .invalid) = true; · rw [if_pos h3]; exact hbound
  rw [if_neg h3]
  by_cases h4 : st.policy.maxFeeSats < fee; · rw [if_pos h4]; exact hbound
  rw [if_neg h4]
  by_cases h5 : (txClass == .hot && decide (st.policy.hotMaxTx < sumOutputs outputs + fee)) = true
  · rw [if_pos h5]; exact hbound
  rw [if_neg h5]
  by_cases h6 : (txClass == .hot && decide (st.policy.hotMaxWindow < activeHotSpend st.policy.hotWindowSecs now st.hotLedger + (sumOutputs outputs + fee))) = true
  · rw [if_pos h6]; exact hbound
  rw [if_neg h6]
  by_cases h7 : (txClass == .refresh && !st.pending.isEmpty) = true
  · rw [if_pos h7]; exact hbound
  rw [if_neg h7]
  by_cases h8 : outputs.isEmpty = true; · rw [if_pos h8]; exact hbound
  rw [if_neg h8]
  by_cases h9 : (!allAboveDust st.policy.dustRelayFee outputs) = true
  · rw [if_pos h9]; exact hbound
  rw [if_neg h9]
  dsimp only
  cases hcls : txClass
  · -- txClass = .hot
    have hhot : (TxClass.hot == TxClass.hot) = true := rfl
    have hnot_gt : ¬ (st.policy.hotMaxWindow < activeHotSpend st.policy.hotWindowSecs now st.hotLedger + (sumOutputs outputs + fee)) := by
      intro hlt
      apply h6
      simp [hcls, hhot, hlt]
    have hact : HotCharge.isActive st.policy.hotWindowSecs now
        { txid := txid, amount := sumOutputs outputs + fee, recordedAt := now, exposed := false } = true := by
      dsimp only [HotCharge.isActive]
      exact decide_eq_true (Nat.le_add_right now st.policy.hotWindowSecs)
    simp only [hhot, ↓reduceIte, activeHotSpend, hact]
    omega
  · -- txClass = .escape
    exact hbound
  · -- txClass = .refresh
    exact hbound

end PolicyProofs
