import PolicyCore

namespace PolicyProofs

open PolicyCore

def isHotAuth : Effect → Bool
  | .authorizeSign _ .hot _ => true
  | _ => false

theorem releaseEffects_armed_no_hot (ps : List PendingSpend) :
    ∀ e ∈ releaseEffects true ps, isHotAuth e = false := by
  induction ps with
  | nil =>
      intro e he
      cases he
  | cons p rest ih =>
      intro e he
      simp only [releaseEffects] at he
      by_cases hskip : (p.duressTrack || (true && p.txClass == .hot)) = true
      · rw [if_pos hskip] at he
        exact ih e he
      · rw [if_neg hskip] at he
        cases he with
        | head =>
            cases hcls : p.txClass
            · exfalso; apply hskip; simp [hcls]; exact Or.inr rfl
            · rfl
            · rfl
        | tail _ htl =>
            exact ih e htl

/-- Law 2a: Poison is permanent and irreversible across every action. -/
theorem law2_poison_irreversible (st : NodeState) (a : Action) (hp : st.poisoned = true) :
    (step st a).state.poisoned = true := by
  cases a with
  | signRequest txid txClass outputs fee verdict now =>
      simp [step, stepSign, hp]
  | tick now =>
      simp [step, stepTick, hp]
  | chainReorg newHeight evicted now =>
      simp [step, stepReorg, hp]
  | poison =>
      simp [step, stepPoison]

/-- Law 2b: A poisoned node emits zero authority effects on every action. -/
theorem law2_poison_no_effects (st : NodeState) (a : Action) (hp : st.poisoned = true) :
    (step st a).effects = [] := by
  cases a with
  | signRequest txid txClass outputs fee verdict now =>
      simp [step, stepSign, hp]
  | tick now =>
      simp [step, stepTick, hp]
  | chainReorg newHeight evicted now =>
      simp [step, stepReorg, hp]
  | poison =>
      simp [step, stepPoison]

/-- Law 2c: Lockdown is permanent and irreversible across every action. -/
theorem law2_lockdown_irreversible (st : NodeState) (a : Action) (hl : st.lockedDown = true) :
    (step st a).state.lockedDown = true := by
  cases a with
  | signRequest txid txClass outputs fee verdict now =>
      by_cases hp : st.poisoned = true <;> simp [step, stepSign, hp, hl]
  | tick now =>
      by_cases hp : st.poisoned = true <;> simp [step, stepTick, hp, hl]
  | chainReorg newHeight evicted now =>
      by_cases hp : st.poisoned = true <;> simp [step, stepReorg, hp, hl]
  | poison =>
      simp [step, stepPoison]

/-- Law 2d: Armed duress state is permanent and irreversible across every action. -/
theorem law2_armed_irreversible (st : NodeState) (a : Action) (ha : st.armed = true) :
    (step st a).state.armed = true := by
  cases a with
  | signRequest txid txClass outputs fee verdict now =>
      dsimp only [step, stepSign]
      split; · exact ha
      split; · exact ha
      split; · exact ha
      split; · exact ha
      split; · exact ha
      split; · exact ha
      split; · exact ha
      split; · exact ha
      split; · exact ha
      dsimp only; rw [ha]; rfl
  | tick now =>
      dsimp only [step, stepTick]
      split; · exact ha
      split; · exact ha
      split; · exact ha
      exact ha
  | chainReorg newHeight evicted now =>
      dsimp only [step, stepReorg]
      split <;> exact ha
  | poison =>
      dsimp only [step, stepPoison]
      exact ha

theorem stepSign_effects_empty
    (st : NodeState) (txid : List UInt8) (txClass : TxClass)
    (outputs : List BtcCodec.TxOut) (fee : Nat) (verdict : PinVerdict) (now : Nat) :
    (stepSign st txid txClass outputs fee verdict now).effects = [] := by
  dsimp only [stepSign]
  by_cases h1 : st.poisoned = true
  · rw [if_pos h1]
  rw [if_neg h1]
  by_cases h2 : st.lockedDown = true
  · rw [if_pos h2]
  rw [if_neg h2]
  by_cases h3 : (verdict == .invalid) = true
  · rw [if_pos h3]
  rw [if_neg h3]
  by_cases h4 : st.policy.maxFeeSats < fee
  · rw [if_pos h4]
  rw [if_neg h4]
  by_cases h5 : (txClass == .hot && decide (st.policy.hotMaxTx < sumOutputs outputs + fee)) = true
  · rw [if_pos h5]
  rw [if_neg h5]
  by_cases h6 : (txClass == .hot && decide (st.policy.hotMaxWindow < activeHotSpend st.policy.hotWindowSecs now st.hotLedger + (sumOutputs outputs + fee))) = true
  · rw [if_pos h6]
  rw [if_neg h6]
  by_cases h7 : (txClass == .refresh && !st.pending.isEmpty) = true
  · rw [if_pos h7]
  rw [if_neg h7]
  by_cases h8 : outputs.isEmpty = true
  · rw [if_pos h8]
  rw [if_neg h8]
  by_cases h9 : (!allAboveDust st.policy.dustRelayFee outputs) = true
  · rw [if_pos h9]
  rw [if_neg h9]

/-- Law 2e: Once armed, a guardian node NEVER emits a Hot signing authorization on any step. -/
theorem law2_armed_never_authorizes_hot (st : NodeState) (a : Action) (ha : st.armed = true) :
    ∀ e ∈ (step st a).effects, isHotAuth e = false := by
  cases a with
  | signRequest txid txClass outputs fee verdict now =>
      rw [show (step st (.signRequest txid txClass outputs fee verdict now)).effects = [] from
        stepSign_effects_empty st txid txClass outputs fee verdict now]
      intro e he; cases he
  | tick now =>
      dsimp only [step, stepTick]
      split
      · intro e he; cases he
      · split
        · intro e he; cases he
        · split
          · intro e he
            cases he with
            | head => rfl
            | tail _ htl => cases htl
          · simpa [ha] using releaseEffects_armed_no_hot (splitMatured now st.pending).1
  | chainReorg newHeight evicted now =>
      dsimp only [step, stepReorg]
      split <;> (intro e he; cases he)
  | poison =>
      intro e he; cases he

/-- Reorg pruning preserves exact activeHotSpend at wall time `now`. -/
theorem activeHotSpend_pruneOnReorg (w now : Nat) (ev : List (List UInt8)) (ledger : List HotCharge) :
    activeHotSpend w now (pruneOnReorg w now ev ledger) = activeHotSpend w now ledger := by
  induction ledger with
  | nil => rfl
  | cons c rest ih =>
      dsimp only [pruneOnReorg]
      by_cases hact : c.isActive w now = true
      · simp [hact, activeHotSpend, ih]
      · have hf : c.isActive w now = false := Bool.eq_false_iff.mpr hact
        by_cases hkeep : (c.exposed || c.isActive w now || !ev.contains c.txid) = true
        · rw [if_pos hkeep]; simp [activeHotSpend, hf, ih]
        · rw [if_neg hkeep]; simp [activeHotSpend, hf, ih]

/-- Law 4a (Reorg Non-Amplification): A chain reorg or eviction NEVER increases remaining Hot budget. -/
theorem law4_reorg_never_amplifies_hot_budget
    (st : NodeState) (newHeight : Nat) (evicted : List (List UInt8)) (now : Nat) :
    remainingHotBudget (step st (.chainReorg newHeight evicted now)).state now ≤
      remainingHotBudget st now := by
  dsimp only [step, stepReorg]
  by_cases hp : st.poisoned = true
  · rw [if_pos hp]; exact Nat.le_refl _
  · rw [if_neg hp]
    dsimp only [remainingHotBudget]
    rw [activeHotSpend_pruneOnReorg]
    exact Nat.le_refl _

/-- Law 4b (Fee-Inclusive Hot Budget & Dust Gate): Any accepted Hot sign request obeys
    fee cap, fee-inclusive per-tx cap, fee-inclusive rolling window cap, non-empty outputs,
    and Core script-specific dust thresholds. -/
theorem law4_hot_admit_respects_caps
    (st : NodeState) (txid : List UInt8) (outputs : List BtcCodec.TxOut)
    (fee : Nat) (verdict : PinVerdict) (now : Nat)
    (hacc : (step st (.signRequest txid .hot outputs fee verdict now)).obs.accepted = true) :
    fee ≤ st.policy.maxFeeSats ∧
    sumOutputs outputs + fee ≤ st.policy.hotMaxTx ∧
    activeHotSpend st.policy.hotWindowSecs now st.hotLedger + (sumOutputs outputs + fee) ≤ st.policy.hotMaxWindow ∧
    outputs.isEmpty = false ∧
    allAboveDust st.policy.dustRelayFee outputs = true := by
  dsimp only [step, stepSign] at hacc
  by_cases h1 : st.poisoned = true
  · rw [if_pos h1] at hacc; cases hacc
  rw [if_neg h1] at hacc
  by_cases h2 : st.lockedDown = true
  · rw [if_pos h2] at hacc; cases hacc
  rw [if_neg h2] at hacc
  by_cases h3 : (verdict == .invalid) = true
  · rw [if_pos h3] at hacc; cases hacc
  rw [if_neg h3] at hacc
  by_cases h4 : st.policy.maxFeeSats < fee
  · rw [if_pos h4] at hacc; cases hacc
  rw [if_neg h4] at hacc
  by_cases h5 : (TxClass.hot == TxClass.hot && decide (st.policy.hotMaxTx < sumOutputs outputs + fee)) = true
  · rw [if_pos h5] at hacc; cases hacc
  rw [if_neg h5] at hacc
  by_cases h6 : (TxClass.hot == TxClass.hot && decide (st.policy.hotMaxWindow < activeHotSpend st.policy.hotWindowSecs now st.hotLedger + (sumOutputs outputs + fee))) = true
  · rw [if_pos h6] at hacc; cases hacc
  rw [if_neg h6] at hacc
  have hnotref : ¬ ((TxClass.hot == TxClass.refresh && !st.pending.isEmpty) = true) := by
    have hne : (TxClass.hot == TxClass.refresh) = false := rfl
    simp [hne]
  rw [if_neg hnotref] at hacc
  by_cases h7 : outputs.isEmpty = true
  · rw [if_pos h7] at hacc; cases hacc
  rw [if_neg h7] at hacc
  by_cases h8 : (!allAboveDust st.policy.dustRelayFee outputs) = true
  · rw [if_pos h8] at hacc; cases hacc
  have h5' : ¬ (st.policy.hotMaxTx < sumOutputs outputs + fee) := by
    intro hlt
    apply h5
    simp [hlt]; rfl
  have h6' : ¬ (st.policy.hotMaxWindow < activeHotSpend st.policy.hotWindowSecs now st.hotLedger + (sumOutputs outputs + fee)) := by
    intro hlt
    apply h6
    simp [hlt]; rfl
  have h8' : allAboveDust st.policy.dustRelayFee outputs = true := by
    cases hd : allAboveDust st.policy.dustRelayFee outputs
    · exfalso; apply h8; simp [hd]
    · rfl
  exact ⟨Nat.not_lt.mp h4, Nat.not_lt.mp h5', Nat.not_lt.mp h6', Bool.eq_false_iff.mpr h7, h8'⟩

/-- SPN-26 refusal ordering: fee cap refusal fires BEFORE shape/dust refusal on dual-fault requests. -/
theorem law4_spn26_fee_before_dust
    (st : NodeState) (txid : List UInt8) (txClass : TxClass)
    (outputs : List BtcCodec.TxOut) (fee : Nat) (verdict : PinVerdict) (now : Nat)
    (hnp : st.poisoned = false) (hnl : st.lockedDown = false)
    (hpin : verdict ≠ .invalid) (hfee : st.policy.maxFeeSats < fee) :
    (step st (.signRequest txid txClass outputs fee verdict now)).obs.refusal = .feeCapExceeded := by
  have hpinB : (verdict == .invalid) = false := by
    cases verdict
    · exact False.elim (hpin rfl)
    · rfl
    · rfl
  simp [step, stepSign, hnp, hnl, hpinB, hfee]

end PolicyProofs
