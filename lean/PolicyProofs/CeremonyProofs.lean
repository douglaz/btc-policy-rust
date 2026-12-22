import PolicyCore
import PolicyProofs.FederationProofs

namespace PolicyProofs

open PolicyCore

/-- Any valid ceremony guarantees a non-empty blocking minority `n - t + 1` whose arming
    leaves strictly fewer than `t` unarmed guardians (preventing any Hot quorum). -/
theorem ceremony_valid_implies_blocking_minority_blocks
    (c : CeremonyParams) (hv : c.isValid = true) :
    1 ≤ c.blockingMinority ∧ c.totalGuardians - c.blockingMinority < c.threshold := by
  dsimp only [CeremonyParams.isValid, CeremonyParams.blockingMinority] at hv ⊢
  simp only [Bool.and_eq_true, decide_eq_true_eq] at hv
  omega

/-- BIP-68 disable bit (bit 31) ALWAYS causes `recoverySequenceMatchesLock` to reject. -/
theorem recovery_lock_rejects_disable_bit (csvBlocks low : Nat) (hlow : low < 2147483648) :
    recoverySequenceMatchesLock csvBlocks (2147483648 + low) = false := by
  dsimp only [recoverySequenceMatchesLock]
  have hbit : ((2147483648 + low) / 2147483648) % 2 = 1 := by omega
  have hne : ¬ (((2147483648 + low) / 2147483648) % 2 = 0) := by omega
  simp [hne]

/-- BIP-68 time-based lock bit (bit 22) ALWAYS causes `recoverySequenceMatchesLock` to reject. -/
theorem recovery_lock_rejects_time_bit (csvBlocks low : Nat) (hlow : low < 4194304) :
    recoverySequenceMatchesLock csvBlocks (4194304 + low) = false := by
  dsimp only [recoverySequenceMatchesLock]
  have hbit : ((4194304 + low) / 4194304) % 2 = 1 := by omega
  have hne : ¬ (((4194304 + low) / 4194304) % 2 = 0) := by omega
  simp [hne]

end PolicyProofs
