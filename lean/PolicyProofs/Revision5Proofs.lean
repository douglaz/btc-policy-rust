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
  simp [State.advance, State.observe, State.pending, notReached, List.filter_filter, Bool.and_assoc]
  congr 1
  apply List.filter_congr
  intro row _
  by_cases live : max s.wall now ≤ row.expiry
  · simp [live]
  · simp [live]

theorem revision5_armed_blocks_hot (s : State) (c : Candidate) (elapsed cutoff : Nat)
    (armed : s.cutoff = some cutoff) :
    s.eligible c false elapsed = false := by
  simp [State.eligible, armed]

theorem revision5_escape_requires_lockdown (s : State) (c : Candidate) (elapsed : Nat)
    (openState : s.locked = false) :
    s.eligible c true elapsed = false := by
  simp [State.eligible, openState]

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

end PolicyProofs
