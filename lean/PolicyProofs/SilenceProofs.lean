import PolicyCore

namespace PolicyProofs

open PolicyCore

/-- Swap Normal and Duress PIN verdicts; leave Invalid unchanged. -/
def swapVerdict : PinVerdict → PinVerdict
  | .invalid => .invalid
  | .normal => .duress
  | .duress => .normal

/-- Swap Normal and Duress PIN verdicts inside an Action; leave all other actions unchanged. -/
def swapPin : Action → Action
  | .signRequest txid txClass outputs fee verdict now =>
      .signRequest txid txClass outputs fee (swapVerdict verdict) now
  | .tick now => .tick now
  | .chainReorg h ev now => .chainReorg h ev now
  | .poison => .poison

/-- Two pending lists have identical public shape (same length and release schedule,
    differing only in the private `duressTrack` bit). -/
def PendingShapeEq : List PendingSpend → List PendingSpend → Prop
  | [], [] => True
  | p :: ps, q :: qs =>
      p.txid = q.txid ∧ p.txClass = q.txClass ∧ p.outflow = q.outflow ∧
      p.fee = q.fee ∧ p.admittedAt = q.admittedAt ∧ p.releaseAt = q.releaseAt ∧
      PendingShapeEq ps qs
  | _, _ => False

theorem PendingShapeEq.refl : ∀ ps, PendingShapeEq ps ps
  | [] => trivial
  | _ :: rest => ⟨rfl, rfl, rfl, rfl, rfl, rfl, PendingShapeEq.refl rest⟩

theorem PendingShapeEq.length_eq {ps qs : List PendingSpend} (h : PendingShapeEq ps qs) :
    ps.length = qs.length := by
  induction ps generalizing qs with
  | nil =>
      cases qs with
      | nil => rfl
      | cons _ _ => exact False.elim h
  | cons p ps ih =>
      cases qs with
      | nil => exact False.elim h
      | cons q qs =>
          simp only [List.length_cons]
          exact congrArg Nat.succ (ih h.2.2.2.2.2.2)

theorem PendingShapeEq.isEmpty_eq {ps qs : List PendingSpend} (h : PendingShapeEq ps qs) :
    ps.isEmpty = qs.isEmpty := by
  cases ps <;> cases qs <;> simp [PendingShapeEq] at h ⊢

/-- Coupled pre-horizon twin states: identical policy, unlock/unpoison status, chain height,
    Hot ledger, and pending public shape — differing ONLY in private duress track & cutoff. -/
structure TwinState (a b : NodeState) : Prop where
  policyEq : a.policy = b.policy
  notPoisonA : a.poisoned = false
  notPoisonB : b.poisoned = false
  notLockA : a.lockedDown = false
  notLockB : b.lockedDown = false
  heightEq : a.chainHeight = b.chainHeight
  ledgerEq : a.hotLedger = b.hotLedger
  pendingEq : PendingShapeEq a.pending b.pending

theorem TwinState.initial (policy : Policy) : TwinState (NodeState.initial policy) (NodeState.initial policy) :=
  { policyEq := rfl
    notPoisonA := rfl
    notPoisonB := rfl
    notLockA := rfl
    notLockB := rfl
    heightEq := rfl
    ledgerEq := rfl
    pendingEq := PendingShapeEq.refl [] }

/-- Explicit SEC-10 scope of SILENCE for a single step:
    neither twin crosses its duress cutoff or matures a pending Hold release on this tick,
    and neither is explicitly poisoned. -/
def PreHorizonStep (st : NodeState) : Action → Prop
  | .signRequest _ _ _ _ _ _ => True
  | .tick now => cutoffReached st now = false ∧ ∀ p ∈ st.pending, now < p.releaseAt
  | .chainReorg _ _ _ => True
  | .poison => False

theorem splitMatured_none {now : Nat} (ps : List PendingSpend) (h : ∀ p ∈ ps, now < p.releaseAt) :
    splitMatured now ps = ([], ps) := by
  induction ps with
  | nil => rfl
  | cons p rest ih =>
      have hp : ¬ (p.releaseAt ≤ now) := Nat.not_le.mpr (h p (List.Mem.head _))
      have hrest : splitMatured now rest = ([], rest) :=
        ih (fun q hq => h q (List.Mem.tail _ hq))
      simp [splitMatured, hrest, hp]

theorem swap_invalid_iff (v : PinVerdict) : (swapVerdict v == PinVerdict.invalid) = (v == PinVerdict.invalid) := by
  cases v <;> rfl

/-- Law 1 (Single-Step Pre-Horizon SILENCE Bisimulation):
    Under TwinState coupling and explicit PreHorizonStep scope (SEC-10),
    Normal and Duress twin nodes emit IDENTICAL PublicObs and preserve TwinState coupling. -/
theorem law1_pre_horizon_step_silence
    (a b : NodeState) (act : Action)
    (ht : TwinState a b)
    (hpreA : PreHorizonStep a act)
    (hpreB : PreHorizonStep b (swapPin act)) :
    (step a act).obs = (step b (swapPin act)).obs ∧
    TwinState (step a act).state (step b (swapPin act)).state := by
  cases act with
  | signRequest txid txClass outputs fee verdict now =>
      simp only [swapPin, step, stepSign]
      have hlen : a.pending.length = b.pending.length := ht.pendingEq.length_eq
      have hemp : a.pending.isEmpty = b.pending.isEmpty := ht.pendingEq.isEmpty_eq
      have hinv : (swapVerdict verdict == PinVerdict.invalid) = (verdict == PinVerdict.invalid) :=
        swap_invalid_iff verdict
      simp only [ht.notPoisonA, ht.notPoisonB, ht.notLockA, ht.notLockB, ht.policyEq, ht.ledgerEq,
        hinv, hemp, Bool.false_eq_true, ↓reduceIte]
      by_cases h1 : (verdict == PinVerdict.invalid) = true
      · simp [h1, hlen, remainingHotBudget, ht.policyEq, ht.ledgerEq]
        exact ht
      by_cases h2 : b.policy.maxFeeSats < fee
      · simp [h1, h2, hlen, remainingHotBudget, ht.policyEq, ht.ledgerEq]
        exact ht
      by_cases h3 : (txClass == TxClass.hot && decide (b.policy.hotMaxTx < sumOutputs outputs + fee)) = true
      · simp [h1, h2, h3, hlen, remainingHotBudget, ht.policyEq, ht.ledgerEq]
        exact ht
      by_cases h4 : (txClass == TxClass.hot && decide (b.policy.hotMaxWindow < activeHotSpend b.policy.hotWindowSecs now b.hotLedger + (sumOutputs outputs + fee))) = true
      · simp [h1, h2, h3, h4, hlen, remainingHotBudget, ht.policyEq, ht.ledgerEq]
        exact ht
      by_cases h5 : (txClass == TxClass.refresh && !b.pending.isEmpty) = true
      · simp [h1, h2, h3, h4, h5, hlen, remainingHotBudget, ht.policyEq, ht.ledgerEq]
        exact ht
      by_cases h6 : outputs.isEmpty = true
      · simp [h1, h2, h3, h4, h5, h6, hlen, remainingHotBudget, ht.policyEq, ht.ledgerEq]
        exact ht
      by_cases h7 : (!allAboveDust b.policy.dustRelayFee outputs) = true
      · simp [h1, h2, h3, h4, h5, h6, h7, hlen, remainingHotBudget, ht.policyEq, ht.ledgerEq]
        exact ht
      simp only [h1, h2, h3, h4, h5, h6, h7, Bool.false_eq_true, ↓reduceIte]
      constructor
      · simp [remainingHotBudget, hlen]
      · exact
          { policyEq := rfl
            notPoisonA := rfl
            notPoisonB := rfl
            notLockA := rfl
            notLockB := rfl
            heightEq := ht.heightEq
            ledgerEq := rfl
            pendingEq := ⟨rfl, rfl, rfl, rfl, rfl, rfl, ht.pendingEq⟩ }
  | tick now =>
      rcases hpreA with ⟨hcutA, hwaitA⟩
      rcases hpreB with ⟨hcutB, hwaitB⟩
      have hsplitA := splitMatured_none a.pending hwaitA
      have hsplitB := splitMatured_none b.pending hwaitB
      have hmarkA : markExposed [] a.hotLedger = a.hotLedger := by
        induction a.hotLedger with
        | nil => rfl
        | cons c rest ih => simp [markExposed, ih]
      have hmarkB : markExposed [] b.hotLedger = b.hotLedger := by
        induction b.hotLedger with
        | nil => rfl
        | cons c rest ih => simp [markExposed, ih]
      simp only [swapPin, step, stepTick, ht.notPoisonA, ht.notPoisonB, ht.notLockA, ht.notLockB,
        hcutA, hcutB, Bool.and_false, Bool.false_eq_true, ↓reduceIte, hsplitA, hsplitB,
        releaseEffects, releasedTxids, hmarkA, hmarkB]
      constructor
      · simp [remainingHotBudget, ht.policyEq, ht.ledgerEq, ht.pendingEq.length_eq]
      · exact
          { policyEq := ht.policyEq
            notPoisonA := rfl
            notPoisonB := rfl
            notLockA := rfl
            notLockB := rfl
            heightEq := ht.heightEq
            ledgerEq := ht.ledgerEq
            pendingEq := ht.pendingEq }
  | chainReorg newHeight evicted now =>
      simp only [swapPin, step, stepReorg, ht.notPoisonA, ht.notPoisonB, Bool.false_eq_true, ↓reduceIte]
      constructor
      · simp [remainingHotBudget, ht.policyEq, ht.ledgerEq, ht.pendingEq.length_eq]
      · exact
          { policyEq := ht.policyEq
            notPoisonA := rfl
            notPoisonB := rfl
            notLockA := ht.notLockA
            notLockB := ht.notLockB
            heightEq := rfl
            ledgerEq := by simp [ht.policyEq, ht.ledgerEq]
            pendingEq := ht.pendingEq }
  | poison =>
      exact False.elim hpreA

/-- Pre-horizon trace predicate: every step in `trace` satisfies PreHorizonStep on both twins. -/
def PreHorizonTrace (a b : NodeState) : List Action → Prop
  | [] => True
  | act :: rest =>
      PreHorizonStep a act ∧ PreHorizonStep b (swapPin act) ∧
      PreHorizonTrace (step a act).state (step b (swapPin act)).state rest

/-- Law 1 (Multi-Step Trace Pre-Horizon SILENCE):
    Across any finite trace staying within the SEC-10 pre-horizon scope, two twin guardians
    with swapped Normal/Duress PINs produce byte-identical public observation traces. -/
theorem law1_pre_horizon_trace_silence
    (a b : NodeState) (trace : List Action)
    (ht : TwinState a b)
    (hpre : PreHorizonTrace a b trace) :
    runObs a trace = runObs b (trace.map swapPin) := by
  induction trace generalizing a b with
  | nil => rfl
  | cons act rest ih =>
      rcases hpre with ⟨hA, hB, hrest⟩
      rcases law1_pre_horizon_step_silence a b act ht hA hB with ⟨hobs, htwin'⟩
      simp only [runObs, List.map_cons]
      rw [hobs, ih (step a act).state (step b (swapPin act)).state htwin' hrest]

end PolicyProofs
