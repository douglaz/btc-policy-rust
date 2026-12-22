import PolicyCore
import PolicyProofs.SafetyProofs
import PolicyProofs.SilenceProofs

namespace PolicyProofs

open PolicyCore

private theorem hasHotAuth_false_of_all_false (effs : List Effect)
    (h : ∀ e ∈ effs, isHotAuth e = false) :
    hasHotAuth effs = false := by
  induction effs with
  | nil => rfl
  | cons e rest ih =>
      have he : isHotAuth e = false := h e (List.Mem.head _)
      have hrest : hasHotAuth rest = false :=
        ih (fun x hx => h x (List.Mem.tail _ hx))
      cases e with
      | authorizeSign txid cls charge =>
          cases cls with
          | hot => cases he
          | escape => exact hrest
          | refresh => exact hrest
      | enterLockdown =>
          exact hrest

/-- Every broadcast step preserves or increases the number of armed guardians. -/
theorem fed_armed_monotone (nodes : List NodeState) (a : Action) :
    armedCount nodes ≤ armedCount (stepBroadcast nodes a).1 := by
  induction nodes with
  | nil => exact Nat.le_refl 0
  | cons st rest ih =>
      dsimp only [stepBroadcast, armedCount]
      by_cases ha : st.armed = true
      · have ha' : (step st a).state.armed = true := law2_armed_irreversible st a ha
        simp only [ha, ha', ↓reduceIte]
        omega
      · have hf : st.armed = false := Bool.eq_false_iff.mpr ha
        simp only [hf, Bool.false_eq_true, ↓reduceIte]
        cases (step st a).state.armed <;> simp <;> omega

/-- Counting bound: the number of guardians emitting Hot authorizations plus
    the number of already-armed guardians never exceeds total federation size. -/
theorem fed_hot_auth_plus_armed_le_total (nodes : List NodeState) (a : Action) :
    countHotAuthNodes (stepBroadcast nodes a).2.2 + armedCount nodes ≤ nodes.length := by
  induction nodes with
  | nil => exact Nat.le_refl 0
  | cons st rest ih =>
      dsimp only [stepBroadcast]
      rcases hrest : stepBroadcast rest a with ⟨sts', obss, effss⟩
      simp only [hrest] at ih
      dsimp only [countHotAuthNodes, armedCount, List.length_cons]
      by_cases ha : st.armed = true
      · have hno : hasHotAuth (step st a).effects = false :=
          hasHotAuth_false_of_all_false _ (law2_armed_never_authorizes_hot st a ha)
        simp only [ha, hno, ↓reduceIte, Bool.false_eq_true]
        omega
      · have hf : st.armed = false := Bool.eq_false_iff.mpr ha
        simp only [hf, Bool.false_eq_true, ↓reduceIte]
        cases hasHotAuth (step st a).effects <;> simp <;> omega

/-- Federation Law 2 (Duress Blocking Quorum): once fewer than `threshold` guardians
    remain unarmed (i.e. at least `n - t + 1` nodes are armed), NO broadcast action
    can ever assemble a `threshold`-of-`n` Hot signing quorum. -/
theorem fed_duress_blocks_hot_quorum
    (nodes : List NodeState) (a : Action) (threshold : Nat)
    (hblock : nodes.length - armedCount nodes < threshold) :
    hotQuorumReached threshold (stepBroadcast nodes a).2.2 = false := by
  have hsum := fed_hot_auth_plus_armed_le_total nodes a
  have hlt : countHotAuthNodes (stepBroadcast nodes a).2.2 < threshold := by omega
  dsimp only [hotQuorumReached]
  exact decide_eq_false (Nat.not_le.mpr hlt)

/-- Pairwise Hot-budget non-amplification relation across every node in a federation. -/
inductive FedBudgetLe (now : Nat) : List NodeState → List NodeState → Prop where
  | nil : FedBudgetLe now [] []
  | cons {a b : NodeState} {as bs : List NodeState} :
      remainingHotBudget a now ≤ remainingHotBudget b now →
      FedBudgetLe now as bs →
      FedBudgetLe now (a :: as) (b :: bs)

/-- Federation Law 4 (Multi-Node Reorg Non-Amplification): a broadcast chain reorg
    never amplifies the remaining Hot budget on any guardian in the federation. -/
theorem fed_reorg_never_amplifies_budget
    (nodes : List NodeState) (newHeight : Nat) (evicted : List (List UInt8)) (now : Nat) :
    FedBudgetLe now
      (stepBroadcast nodes (.chainReorg newHeight evicted now)).1
      nodes := by
  induction nodes with
  | nil => exact FedBudgetLe.nil
  | cons st rest ih =>
      dsimp only [stepBroadcast]
      exact FedBudgetLe.cons
        (law4_reorg_never_amplifies_hot_budget st newHeight evicted now)
        ih

/-- Pairwise pre-horizon twin federation states. -/
inductive FedTwinState : List NodeState → List NodeState → Prop where
  | nil : FedTwinState [] []
  | cons {a b : NodeState} {as bs : List NodeState} :
      TwinState a b → FedTwinState as bs → FedTwinState (a :: as) (b :: bs)

/-- Pre-horizon scope across every node in a federation. -/
def FedPreHorizon : List NodeState → Action → Prop
  | [], _ => True
  | st :: rest, a => PreHorizonStep st a ∧ FedPreHorizon rest a

/-- Federation Law 1 (Multi-Node Pre-Horizon SILENCE): across an entire twin federation
    within the pre-horizon scope, swapping Normal and Duress PINs produces byte-identical
    public observations on every guardian and preserves the twin-federation relation. -/
theorem fed_broadcast_pre_horizon_silence
    {nodesA nodesB : List NodeState} {a : Action}
    (htwin : FedTwinState nodesA nodesB)
    (hpreA : FedPreHorizon nodesA a)
    (hpreB : FedPreHorizon nodesB (swapPin a)) :
    (stepBroadcast nodesA a).2.1 = (stepBroadcast nodesB (swapPin a)).2.1 ∧
    FedTwinState (stepBroadcast nodesA a).1 (stepBroadcast nodesB (swapPin a)).1 := by
  induction htwin with
  | nil =>
      exact ⟨rfl, FedTwinState.nil⟩
  | cons hnode hrest ih =>
      have hstep := law1_pre_horizon_step_silence _ _ _ hnode hpreA.1 hpreB.1
      have htail := ih hpreA.2 hpreB.2
      dsimp only [stepBroadcast]
      exact ⟨by rw [hstep.1, htail.1], FedTwinState.cons hstep.2 htail.2⟩

/-- NCH-21 Constant-Size Carrier Framing: every encoded carrier frame (heartbeat,
    duress arm, or lockdown) has exact length `carrierWireBytes` (512 bytes). -/
theorem fed_carrier_wire_length_constant (senderId epoch : Nat) (kind : CarrierKind) :
    (encodeCarrierFrame senderId epoch kind).length = carrierWireBytes := by
  dsimp only [encodeCarrierFrame, padCarrierBytes]
  simp only [List.length_append, List.length_replicate, List.length_take]
  omega

/-- Carrier propagation preserves Poison fail-closed irreversibility. -/
theorem fed_applyCarrier_poison_inert (st : NodeState) (frame : CarrierFrame)
    (hp : st.poisoned = true) :
    applyCarrier st frame = st := by
  simp [applyCarrier, hp]

/-- Carrier propagation preserves Armed irreversibility. -/
theorem fed_applyCarrier_armed_monotone (st : NodeState) (frame : CarrierFrame)
    (ha : st.armed = true) :
    (applyCarrier st frame).armed = true := by
  dsimp only [applyCarrier]
  by_cases hp : st.poisoned = true
  · simp [hp, ha]
  · simp only [hp, Bool.false_eq_true, ↓reduceIte]
    cases frame.kind with
    | heartbeat => exact ha
    | duressArm _ => rfl
    | lockdown => rfl

/-- Recovery timelock soundness: any accepted nSequence satisfies block-based CSV >= csvBlocks. -/
theorem recoverySequenceMatchesLock_sound (csvBlocks nSequence : Nat)
    (h : recoverySequenceMatchesLock csvBlocks nSequence = true) :
    (nSequence / 2147483648) % 2 = 0 ∧
    (nSequence / 4194304) % 2 = 0 ∧
    csvBlocks ≤ nSequence % 65536 := by
  dsimp only [recoverySequenceMatchesLock] at h
  simp only [Bool.and_eq_true, decide_eq_true_eq] at h
  exact ⟨h.1.1, h.1.2, h.2⟩

end PolicyProofs
