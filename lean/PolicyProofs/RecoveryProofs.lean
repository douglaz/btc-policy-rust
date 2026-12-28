import PolicyCore.Recovery

namespace PolicyProofs

open PolicyCore

/-- Recovery timelock soundness: any accepted nSequence satisfies block-based CSV >= csvBlocks. -/
theorem recoverySequenceMatchesLock_sound (csvBlocks nSequence : Nat)
    (h : recoverySequenceMatchesLock csvBlocks nSequence = true) :
    (nSequence / 2147483648) % 2 = 0 ∧
    (nSequence / 4194304) % 2 = 0 ∧
    csvBlocks ≤ nSequence % 65536 := by
  dsimp only [recoverySequenceMatchesLock] at h
  simp only [Bool.and_eq_true, decide_eq_true_eq] at h
  exact ⟨h.1.1, h.1.2, h.2⟩

/-- BIP-68 disable bit (bit 31) ALWAYS causes `recoverySequenceMatchesLock` to reject. -/
theorem recovery_lock_rejects_disable_bit (csvBlocks low : Nat) (hlow : low < 2147483648) :
    recoverySequenceMatchesLock csvBlocks (2147483648 + low) = false := by
  dsimp only [recoverySequenceMatchesLock]
  have hne : ¬ (((2147483648 + low) / 2147483648) % 2 = 0) := by omega
  rw [decide_eq_false hne]
  rfl

/-- BIP-68 time-based lock bit (bit 22) ALWAYS causes `recoverySequenceMatchesLock` to reject. -/
theorem recovery_lock_rejects_time_bit (csvBlocks low : Nat) (hlow : low < 4194304) :
    recoverySequenceMatchesLock csvBlocks (4194304 + low) = false := by
  dsimp only [recoverySequenceMatchesLock]
  have hne : ¬ (((4194304 + low) / 4194304) % 2 = 0) := by omega
  rw [decide_eq_false hne]
  simp

end PolicyProofs
