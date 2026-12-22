import PolicyCore
import PolicyProofs.FederationProofs

namespace PolicyProofs

open PolicyCore

/-- Multi-step broadcast execution across a federation of guardians. -/
def stepFedTrace (nodes : List NodeState) :
    List Action → List NodeState × List (List PublicObs) × List (List (List Effect))
  | [] => (nodes, [], [])
  | a :: rest =>
      let (nodes1, obss1, effs1) := stepBroadcast nodes a
      let (nodesF, obssR, effsR) := stepFedTrace nodes1 rest
      (nodesF, obss1 :: obssR, effs1 :: effsR)

/-- Multi-step pre-horizon scope for a federation trace. -/
def FedPreHorizonTrace : List NodeState → List Action → Prop
  | _, [] => True
  | nodes, a :: rest =>
      FedPreHorizon nodes a ∧ FedPreHorizonTrace (stepBroadcast nodes a).1 rest

private theorem stepBroadcast_length (nodes : List NodeState) (a : Action) :
    (stepBroadcast nodes a).1.length = nodes.length := by
  induction nodes with
  | nil => rfl
  | cons _ _ ih =>
      dsimp only [stepBroadcast, List.length_cons]
      exact congrArg Nat.succ ih

/-- Federation Trace Law 1 (Multi-Node Multi-Step Pre-Horizon SILENCE):
    Across ANY pre-horizon trace `acts : List Action` on twin federations, EVERY node
    emits byte-identical `PublicObs` on EVERY step of the trace. -/
theorem fed_trace_pre_horizon_silence
    {nodesA nodesB : List NodeState} {acts : List Action}
    (htwin : FedTwinState nodesA nodesB)
    (hpreA : FedPreHorizonTrace nodesA acts)
    (hpreB : FedPreHorizonTrace nodesB (acts.map swapPin)) :
    (stepFedTrace nodesA acts).2.1 = (stepFedTrace nodesB (acts.map swapPin)).2.1 ∧
    FedTwinState (stepFedTrace nodesA acts).1 (stepFedTrace nodesB (acts.map swapPin)).1 := by
  induction acts generalizing nodesA nodesB with
  | nil =>
      exact ⟨rfl, htwin⟩
  | cons a rest ih =>
      dsimp only [List.map, stepFedTrace, FedPreHorizonTrace] at hpreA hpreB ⊢
      have h1 := fed_broadcast_pre_horizon_silence htwin hpreA.1 hpreB.1
      have hrest := ih h1.2 hpreA.2 hpreB.2
      exact ⟨congrArg₂ List.cons h1.1 hrest.1, hrest.2⟩

/-- Federation Trace Law 2 (Permanent Duress Quorum Block):
    Once fewer than `threshold` guardians remain unarmed (`nodes.length - armedCount nodes < t`),
    NO step anywhere in ANY arbitrarily long action trace `acts : List Action` can ever
    assemble a `threshold`-of-`n` Hot signing quorum. -/
theorem fed_trace_duress_blocks_hot_quorum_forever
    (nodes : List NodeState) (acts : List Action) (threshold : Nat)
    (hblock : nodes.length - armedCount nodes < threshold) :
    ∀ effss ∈ (stepFedTrace nodes acts).2.2, hotQuorumReached threshold effss = false := by
  induction acts generalizing nodes with
  | nil =>
      intro _ h; cases h
  | cons a rest ih =>
      dsimp only [stepFedTrace]
      have hnow := fed_duress_blocks_hot_quorum nodes a threshold hblock
      have hlen := stepBroadcast_length nodes a
      have harm := fed_armed_monotone nodes a
      have hblock' : (stepBroadcast nodes a).1.length - armedCount (stepBroadcast nodes a).1 < threshold := by
        omega
      have htail := ih (stepBroadcast nodes a).1 hblock'
      intro effss hmem
      cases hmem with
      | head => exact hnow
      | tail _ htl => exact htail effss htl

private theorem fedBudgetLe_trans {now : Nat} {xs ys zs : List NodeState}
    (h1 : FedBudgetLe now xs ys) (h2 : FedBudgetLe now ys zs) :
    FedBudgetLe now xs zs := by
  induction h1 generalizing zs with
  | nil =>
      cases h2
      exact FedBudgetLe.nil
  | cons hhead _ ih =>
      cases h2 with
      | cons hhead2 htail2 =>
          exact FedBudgetLe.cons (Nat.le_trans hhead hhead2) (ih htail2)

private theorem fedBudgetLe_refl (now : Nat) (xs : List NodeState) : FedBudgetLe now xs xs := by
  induction xs with
  | nil => exact FedBudgetLe.nil
  | cons _ _ ih => exact FedBudgetLe.cons (Nat.le_refl _) ih

/-- Federation Trace Law 4 (Multi-Node Multi-Reorg Non-Amplification):
    Across ANY sequence of broadcast chain reorgs at wall time `now`, NO guardian
    in the federation ever gains Hot velocity budget. -/
theorem fed_trace_reorg_sequence_never_amplifies_any_node
    (nodes : List NodeState) (reorgs : List (Nat × List (List UInt8))) (now : Nat) :
    FedBudgetLe now
      (stepFedTrace nodes (reorgs.map fun (h, ev) => Action.chainReorg h ev now)).1
      nodes := by
  induction reorgs generalizing nodes with
  | nil =>
      exact fedBudgetLe_refl now nodes
  | cons p rest ih =>
      rcases p with ⟨h, ev⟩
      dsimp only [List.map, stepFedTrace]
      have h1 := fed_reorg_never_amplifies_budget nodes h ev now
      have h2 := ih (stepBroadcast nodes (.chainReorg h ev now)).1
      exact fedBudgetLe_trans h2 h1

/-- Carrier Broadcast Monotonicity: applying a peer Carrier frame across all guardians
    never reduces the count of duress-armed guardians in the federation. -/
theorem fed_applyCarrier_all_armed_monotone
    (nodes : List NodeState) (frame : CarrierFrame) :
    armedCount nodes ≤ armedCount (nodes.map fun st => applyCarrier st frame) := by
  induction nodes with
  | nil => exact Nat.le_refl 0
  | cons st rest ih =>
      dsimp only [List.map, armedCount]
      by_cases ha : st.armed = true
      · have ha' := fed_applyCarrier_armed_monotone st frame ha
        simp only [ha, ha', ↓reduceIte]
        omega
      · have hf : st.armed = false := Bool.eq_false_iff.mpr ha
        simp only [hf, Bool.false_eq_true, ↓reduceIte]
        cases (applyCarrier st frame).armed <;> simp <;> omega

end PolicyProofs
