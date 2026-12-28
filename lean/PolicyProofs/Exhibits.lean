import PolicyCore
import PolicyProofs.Revision5Proofs

namespace PolicyProofs

open PolicyCore

/-- Exhibit 1 (Non-Vacuity of BIP-68 CSV Recovery Lock): Concrete checks for csv=144
    confirming 144 passes while 143, disable-bit (bit 31), and time-bit (bit 22) all fail. -/
theorem exhibit_csv_144_accepts_and_rejects :
    recoverySequenceMatchesLock 144 144 = true ∧
    recoverySequenceMatchesLock 144 143 = false ∧
    recoverySequenceMatchesLock 144 2147483792 = false ∧
    recoverySequenceMatchesLock 144 4194448 = false := by
  decide

/-- Two of three guardians, a duress delay of 60 seconds and a slack of 10. -/
private def exhibitGuardian : Revision5.State :=
  { config :=
      { hotMaxTx := 100, hotMaxWindow := 150, hotWindow := 3600, hold := 15, slack := 10
        duressDelay := 60, epsilon := 1, deliveryHorizon := 5, maxAge := 600, refreshAge := 100
        refreshRate := 100, coverage := 95, escapeFloor := 1, threshold := 2, selfId := 0
        pinAttempts := 5, pinWindow := 600, pinBackoff := [0], pinLockout := 600 } }

/-- A Spend that this guardian refuses for want of evidence, and the peer copy that completes its
holder quorum. The commitment lives 30 seconds. -/
private def exhibitDecision (nonce : String) (now : Nat) : List Revision5.Command :=
  let admit : Revision5.Command :=
    { kind := "admit", now, elapsed := 1000 * now, id := "", escape := "", nonce, carrier := ""
      signature := nonce, claim := "", outerStale := false, seen := now, peer := none
      timestamp := 0, pin := 1, expiry := now + 30, coins := [], escapeCoins := [], fee := 0
      hotCharge := 0, age := 0, size := 0, present := false, escapeAmount := 0, vaultAmount := 0
      refresh := false, key := "", oversize := false, malformed := false, subordinated := false
      early := none, late := none, escapeViolation := none }
  [admit, { admit with kind := "receipt", peer := some 1 }]

/-- Exhibit 2: a decision every 50 seconds moves `T` for as long as they come, and the rows of the
earlier ones still leave 70 seconds after their own. -/
theorem exhibit_repeated_decisions_keep_no_old_row :
    let inputs := [("a", 1000), ("b", 1050), ("c", 1100), ("d", 1150), ("e", 1200)].flatMap
      fun row => exhibitDecision row.1 row.2
    let last := inputs.foldl (fun state input => (Revision5.step state input).1) exhibitGuardian
    last.deadline = 1260 ∧ last.candidates.map (fun row => (row.nonce, row.opened)) =
      [("e", true), ("d", true)] := by
  decide

end PolicyProofs
