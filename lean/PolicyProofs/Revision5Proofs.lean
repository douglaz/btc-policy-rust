import PolicyCore.Revision5

namespace PolicyProofs

open PolicyCore.Revision5

theorem revision5_lockdown_irreversible (s : State) (now : Nat) (h : s.locked = true) :
    (s.advance now).locked = true := by
  simp [State.advance, h]

theorem revision5_pre_horizon_silence (s : State) (now cutoff : Nat)
    (before : max s.wall now < cutoff) :
    ({ s with cutoff := some cutoff }.advance now).observe "ok" =
      ({ s with cutoff := none }.advance now).observe "ok" := by
  have notReached : ¬ cutoff ≤ max s.wall now := Nat.not_le.mpr before
  simp [State.advance, State.observe, State.pending, notReached]

theorem revision5_open_intent_covers_refresh (s : State) (c : Candidate)
    (resident : c ∈ s.candidates) (spend : c.refresh = false) (opened : c.opened = true)
    (before : s.wall < c.firstSeen + s.config.duressDelay) : s.refreshBlocked = true := by
  have covered : s.candidates.any (fun row =>
      !row.refresh && row.opened && s.wall < row.firstSeen + s.config.duressDelay) = true := by
    exact List.any_eq_true.mpr ⟨c, resident, by simp [spend, opened, before]⟩
  simp [State.refreshBlocked, covered]

theorem revision5_armed_blocks_hot (s : State) (c : Candidate) (elapsed cutoff : Nat)
    (armed : s.cutoff = some cutoff) :
    s.eligible c false elapsed = false := by
  simp [State.eligible, armed]

theorem revision5_escape_requires_lockdown (s : State) (c : Candidate) (elapsed : Nat)
    (openState : s.locked = false) :
    s.eligible c true elapsed = false := by
  simp [State.eligible, openState]

theorem revision5_settled_blocks_hot (s : State) (c : Candidate) (elapsed : Nat)
    (settled : c.settled = true) : s.eligible c false elapsed = false := by
  simp [State.eligible, settled]

/-- Settlement never ends an Escape. Its window does. -/
theorem revision5_only_the_window_ends_an_escape (s : State) (c : Candidate) (elapsed : Nat) :
    s.eligible { c with settled := true } true elapsed = s.eligible c true elapsed ∧
      (s.eligible c true elapsed = true → s.wall ≤ s.cutoff.getD 0 + s.config.slack) := by
  refine ⟨rfl, fun due => ?_⟩
  simp only [State.eligible, State.deadline, Bool.and_eq_true, decide_eq_true_eq] at due
  exact due.1.2

theorem revision5_conflicting_authority_rejected (s : State) (c : Candidate)
    (branch : Bool) (point prior id : String) (different : prior ≠ id)
    (spends : point ∈ c.inputs branch) (released : (point, branch, prior) ∈ s.released) :
    s.maySign c branch id = false := by
  cases allowed : s.maySign c branch id with
  | false => rfl
  | true =>
    have atPoint := List.all_eq_true.mp allowed point spends
    have found : s.released.any (fun (old, path, owner) =>
        point == old && path == branch && owner != id) = true := by
      apply List.any_eq_true.mpr
      exact ⟨(point, branch, prior), released, by simp [different]⟩
    simp [found] at atPoint

/-! ## Admission outcomes -/

/-- Only the gates `SPN-5` and `SPN-19` name may relay a Spend. -/
theorem revision5_spend_relay_gates (gate : Gate) (relayed : gate.propagates false = true) :
    gate = .horizon ∨ gate.stages = true := by
  cases gate <;> simp_all [Gate.propagates, Gate.stages]

/-- A holder always relays the Carrier it holds. -/
theorem revision5_staged_gates_relay (gate : Gate) (staged : gate.stages = true) :
    gate.propagates false = true := by
  simp [Gate.propagates, staged]

/-- A policy refusal of the Spend or of its Escape is neither relayed nor staged. -/
theorem revision5_policy_refusal_private (s : State) (input : Command) (gate : Gate)
    (duress : Bool) (delay : Nat)
    (policy : gate = .malformed ∨ gate = .oversize ∨ gate = .coverage ∨
      (∃ reason, gate = .escapeViolation reason) ∨
      ∃ reason, reason ≠ .hotBudget ∧ gate = .violation reason) :
    (s.remember input gate duress delay).2.relay = false ∧
      (s.remember input gate duress delay).1.candidates = s.candidates := by
  have quiet : gate.stages = false ∧ gate ≠ .accepted ∧ ∀ refresh, gate.propagates refresh = false := by
    rcases policy with h | h | h | ⟨reason, h⟩ | ⟨reason, other, h⟩ <;> subst h
    · exact ⟨rfl, by simp, by intro r; cases r <;> rfl⟩
    · exact ⟨rfl, by simp, by intro r; cases r <;> rfl⟩
    · exact ⟨rfl, by simp, by intro r; cases r <;> rfl⟩
    · exact ⟨rfl, by simp, by intro r; cases r <;> rfl⟩
    · refine ⟨?_, by simp, ?_⟩
      · cases reason <;> first | rfl | exact absurd rfl other
      · intro r
        cases r <;> cases reason <;> first | rfl | exact absurd rfl other
  obtain ⟨unstaged, unaccepted, unrelayed⟩ := quiet
  simp [State.remember, unstaged, unaccepted, unrelayed]

/-- Whatever ends an admission, its relay bit is the deciding gate's own flag. -/
theorem revision5_remember_answers_by_gate (s : State) (input : Command) (gate : Gate)
    (duress : Bool) (delay : Nat) :
    (s.remember input gate duress delay).2.relay = gate.propagates input.refresh ∧
      (s.remember input gate duress delay).2.code = gate.code := by
  cases repeated : gate == .repeated <;> cases accepted : gate == .accepted <;>
    cases quiet : (input.refresh || !gate.stages) <;>
      simp [State.remember, State.observe, repeated, accepted, quiet]

/-- A relayed admission passed every gate that leaves the nonce unused, and the gate that
answered it is one that may relay. -/
theorem revision5_admission_relay (s : State) (input : Command)
    (relayed : (s.admit input).2.relay = true) :
    s.ingressGate input = "ok" ∧ ∃ gate : Gate,
      gate.propagates input.refresh = true ∧ (s.admit input).2.code = gate.code := by
  cases passed : s.ingressGate input == "ok" with
  | false =>
    have refused : (s.ingressGate input != "ok") = true := by simp [bne, passed]
    simp [State.admit, refused, State.observe] at relayed
  | true =>
    have open_ : (s.ingressGate input != "ok") = false := by simp [bne, passed]
    have ruled : ∃ state gate duress delay,
        s.admit input = State.remember state input gate duress delay := by
      simp only [State.admit, open_]
      repeat' split
      all_goals first | contradiction | exact ⟨_, _, _, _, rfl⟩
    obtain ⟨state, gate, duress, delay, same⟩ := ruled
    have answer := revision5_remember_answers_by_gate state input gate duress delay
    rw [same] at relayed ⊢
    exact ⟨by simpa using passed, gate, answer.1 ▸ relayed, answer.2⟩

/-- End to end: a Spend with a policy violation gets that violation as its answer, reaches no
peer and leaves this node outside the Carrier's holder set. -/
theorem revision5_violating_spend_stays_local (s : State) (input : Command) (reason : Violation)
    (policy : reason ≠ .hotBudget) (spend : input.refresh = false)
    (passed : s.ingressGate input = "ok") (entered : s.entryGate input = none)
    (timely : s.lateGate input = none) (unlocked : s.pinLockedUntil ≤ input.elapsed / 1000)
    (pin : input.pin ≠ 0) (decoded : input.malformed = false) (fresh : s.retained input = false)
    (evidence : input.present = true) (violated : input.violation s.config = some reason) :
    (s.admit input).2.code = reason.code ∧ (s.admit input).2.relay = false ∧
      (s.admit input).1.candidates = s.candidates := by
  have charge : s.chargePin input = (s, none, 0) := by
    simp [State.chargePin, Nat.not_lt.mpr unlocked, pin]
  have ruled : s.ruleSpend input = .violation reason := by
    simp [State.ruleSpend, decoded, fresh, evidence, violated]
  have result : s.admit input = s.remember input (.violation reason) (input.pin == 2) := by
    simp [State.admit, passed, entered, timely, spend, charge, ruled]
  rw [result]
  have hidden := revision5_policy_refusal_private s input (.violation reason) (input.pin == 2) 0
    (.inr (.inr (.inr (.inr ⟨reason, policy, rfl⟩))))
  exact ⟨(revision5_remember_answers_by_gate s input _ _ 0).2, hidden⟩

/-- The first violation of a decodable, fresh Spend is the one the caller is told. -/
theorem revision5_violation_preserved (s : State) (input : Command) (reason : Violation)
    (decoded : input.malformed = false) (fresh : s.retained input = false)
    (evidence : input.present = true) (violated : input.violation s.config = some reason) :
    s.ruleSpend input = .violation reason ∧ (Gate.violation reason).code = reason.code := by
  simp [State.ruleSpend, decoded, fresh, evidence, violated, Gate.code]

/-- A check before the Hot cap hides the cap, and the cap hides every later check (`SPN-26`). -/
theorem revision5_violation_order (input : Command) (cfg : Config) (reason : Violation) :
    (input.early = some reason → input.violation cfg = some reason) ∧
      (input.early = none → cfg.hotMaxTx < input.hotCharge → input.violation cfg = some .hotBudget) := by
  constructor
  · intro first
    simp [Command.violation, first]
  · intro first over
    simp [Command.violation, first, over]

/-- The retained acceptance key answers before backend evidence and policy are read again. -/
theorem revision5_retained_key_repeats (s : State) (input : Command)
    (decoded : input.malformed = false) (known : s.retained input = true) :
    s.ruleSpend input = .repeated := by
  simp [State.ruleSpend, decoded, known]

/-- A repeated acceptance answers with the first one verbatim, charges nothing and is relayed. -/
theorem revision5_repeat_is_verbatim (s : State) (input : Command) (first : Acceptance)
    (duress : Bool) (delay : Nat) (known : s.acceptance input = some first) :
    let result := s.remember input .repeated duress delay
    result.2.firstSeen = first.firstSeen ∧ result.2.remaining = first.remaining ∧
      result.2.relay = true ∧ result.1.charges = s.charges := by
  cases kind : input.refresh <;>
    simp [State.remember, State.observe, State.charged, Gate.stages, Gate.propagates, known, kind]

/-- An acceptance is retained under its key, so the same request under a new nonce repeats it. -/
theorem revision5_acceptance_retained (s : State) (input : Command) (duress : Bool) (delay : Nat)
    (keyed : input.key.isEmpty = false) :
    (s.remember input .accepted duress delay).1.retained input = true := by
  cases known : s.acceptances.any (·.key == input.key) <;>
    simp [State.remember, State.retained, keyed, known]

/-- An export stays strictly after the concealment horizon and inside the Escape window. -/
theorem revision5_export_window (s : State) (input : Command)
    (exported : (s.exportParent input).2.code = "export") :
    ∃ start, s.cutoff = some start ∧ start + s.config.deliveryHorizon < s.wall ∧
      s.wall ≤ start + s.config.slack := by
  unfold State.exportParent at exported
  dsimp only at exported
  split at exported
  · rename_i allowed
    have window : s.exportWindow = true := by
      simp only [Bool.and_eq_true] at allowed
      exact allowed.1.2
    cases start : s.cutoff with
    | none => simp [State.exportWindow, start] at window
    | some value =>
      refine ⟨value, rfl, ?_⟩
      simpa [State.exportWindow, start] using window
  · simp [State.observe] at exported

end PolicyProofs
