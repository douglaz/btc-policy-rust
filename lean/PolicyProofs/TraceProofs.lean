import PolicyCore
import PolicyProofs.SafetyProofs
import PolicyProofs.ProvenanceProofs

namespace PolicyProofs

open PolicyCore

/-- Trace Law 2a: Once poisoned, a guardian stays poisoned across ANY action trace
    and emits zero authority effects on every step of the trace. -/
theorem trace_poison_irreversible_and_zero_effects
    (st : NodeState) (acts : List Action) (hp : st.poisoned = true) :
    (stepTrace st acts).1.poisoned = true ∧
    ∀ effs ∈ (stepTrace st acts).2.2, effs = [] := by
  induction acts generalizing st with
  | nil =>
      exact ⟨hp, fun _ h => by cases h⟩
  | cons a rest ih =>
      have hp1 : (step st a).state.poisoned = true := law2_poison_irreversible st a hp
      have he1 : (step st a).effects = [] := law2_poison_no_effects st a hp
      have hrest := ih (step st a).state hp1
      dsimp only [stepTrace]
      refine ⟨hrest.1, ?_⟩
      intro effs hmem
      cases hmem with
      | head => exact he1
      | tail _ htl => exact hrest.2 effs htl

/-- Trace Law 2b: Once armed in duress, a guardian stays armed across ANY action trace
    and NEVER emits a Hot signing authorization on ANY step in the trace. -/
theorem trace_armed_never_authorizes_hot
    (st : NodeState) (acts : List Action) (ha : st.armed = true) :
    (stepTrace st acts).1.armed = true ∧
    ∀ effs ∈ (stepTrace st acts).2.2, ∀ e ∈ effs, isHotAuth e = false := by
  induction acts generalizing st with
  | nil =>
      exact ⟨ha, fun _ h => by cases h⟩
  | cons a rest ih =>
      have ha1 : (step st a).state.armed = true := law2_armed_irreversible st a ha
      have he1 := law2_armed_never_authorizes_hot st a ha
      have hrest := ih (step st a).state ha1
      dsimp only [stepTrace]
      refine ⟨hrest.1, ?_⟩
      intro effs hmem
      cases hmem with
      | head => exact he1
      | tail _ htl => exact hrest.2 effs htl

/-- Trace Law 4a: Any sequence of chain reorgs at wall time `now` NEVER amplifies
    the guardian's remaining Hot velocity budget. -/
theorem trace_reorg_sequence_never_amplifies_budget
    (st : NodeState) (reorgs : List (Nat × List (List UInt8))) (now : Nat) :
    remainingHotBudget
        (stepTrace st (reorgs.map fun (h, ev) => Action.chainReorg h ev now)).1 now ≤
      remainingHotBudget st now := by
  induction reorgs generalizing st with
  | nil =>
      exact Nat.le_refl _
  | cons p rest ih =>
      rcases p with ⟨h, ev⟩
      dsimp only [List.map, stepTrace]
      have h1 := law4_reorg_never_amplifies_hot_budget st h ev now
      have h2 := ih (step st (.chainReorg h ev now)).state
      exact Nat.le_trans h2 h1

/-- Trace Law 4b: Any sequence of sign requests at wall time `now` preserves the
    rolling Hot window cap invariant `activeHotSpend ≤ hotMaxWindow`. -/
theorem trace_sign_sequence_preserves_window_bound
    (st : NodeState)
    (reqs : List (List UInt8 × TxClass × List BtcCodec.TxOut × Nat × PinVerdict))
    (now : Nat)
    (hbound : activeHotSpend st.policy.hotWindowSecs now st.hotLedger ≤ st.policy.hotMaxWindow) :
    let stFinal :=
      (stepTrace st (reqs.map fun (txid, cls, outs, fee, v) =>
        Action.signRequest txid cls outs fee v now)).1
    activeHotSpend stFinal.policy.hotWindowSecs now stFinal.hotLedger ≤ stFinal.policy.hotMaxWindow := by
  induction reqs generalizing st with
  | nil =>
      exact hbound
  | cons q rest ih =>
      rcases q with ⟨txid, cls, outs, fee, v⟩
      dsimp only [List.map, stepTrace]
      have h1 := law4_hot_admit_preserves_window_bound st txid cls outs fee v now hbound
      exact ih (step st (.signRequest txid cls outs fee v now)).state h1

end PolicyProofs
