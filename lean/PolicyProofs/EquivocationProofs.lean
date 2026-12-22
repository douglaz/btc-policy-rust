import PolicyCore

namespace PolicyProofs

open PolicyCore

private theorem lookupSighash_none_not_mem {txid : List UInt8} {log : SignLog}
    (h : lookupSighash txid log = Option.none) :
    ∀ sh, (txid, sh) ∉ log := by
  induction log with
  | nil =>
      intro sh hmem
      cases hmem
  | cons p rest ih =>
      rcases p with ⟨t, s⟩
      dsimp only [lookupSighash] at h
      by_cases heq : (t == txid) = true
      · rw [if_pos heq] at h; cases h
      · rw [if_neg heq] at h
        intro sh hmem
        cases hmem with
        | head =>
            apply heq
            exact beq_self_eq_true txid
        | tail _ htl =>
            exact ih h sh htl

/-- Law 3d (Anti-Equivocation Invariant): `recordSigIfConsistent` preserves `NoEquivocation`
    across every signing attempt—a guardian can never record two distinct sighashes for one txid. -/
theorem law3_recordSig_preserves_no_equivocation
    (log : SignLog) (txid sighash : List UInt8) (hinv : NoEquivocation log) :
    NoEquivocation (recordSigIfConsistent log txid sighash).2 := by
  dsimp only [recordSigIfConsistent]
  cases hlu : lookupSighash txid log with
  | none =>
      have hnot := lookupSighash_none_not_mem hlu
      intro t sh1 sh2 hm1 hm2
      cases hm1 with
      | head =>
          cases hm2 with
          | head => rfl
          | tail _ htl2 => exact False.elim (hnot sh2 htl2)
      | tail _ htl1 =>
          cases hm2 with
          | head => exact False.elim (hnot sh1 htl1)
          | tail _ htl2 => exact hinv t sh1 sh2 htl1 htl2
  | some prev =>
      by_cases heq : (prev == sighash) = true
      · simp only [heq, ↓reduceIte]; exact hinv
      · simp only [heq, ↓reduceIte]; exact hinv

/-- Law 3e (Sign Log Monotonicity): Every previously recorded `(txid, sighash)` stays recorded
    after any subsequent `recordSigIfConsistent` call. -/
theorem law3_recordSig_monotone
    (log : SignLog) (txid sighash : List UInt8) :
    ∀ entry ∈ log, entry ∈ (recordSigIfConsistent log txid sighash).2 := by
  dsimp only [recordSigIfConsistent]
  cases lookupSighash txid log with
  | none =>
      intro entry hmem
      exact List.Mem.tail _ hmem
  | some prev =>
      by_cases heq : (prev == sighash) = true
      · simp only [heq, ↓reduceIte]; intro entry hmem; exact hmem
      · simp only [heq, ↓reduceIte]; intro entry hmem; exact hmem

end PolicyProofs
