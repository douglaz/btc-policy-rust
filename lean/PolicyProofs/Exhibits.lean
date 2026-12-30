import PolicyCore
import PolicyProofs.Revision5Proofs

namespace PolicyProofs

open PolicyCore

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
  [{ admit with kind := "arm" }, admit, { admit with kind := "receipt", peer := some 1 }]

/-- Exhibit: a decision every 50 seconds moves `T` for as long as they come, and the rows of the
earlier ones still leave 70 seconds after their own. -/
theorem exhibit_repeated_decisions_keep_no_old_row :
    let inputs := [("a", 1000), ("b", 1050), ("c", 1100), ("d", 1150), ("e", 1200)].flatMap
      fun row => exhibitDecision row.1 row.2
    let last := inputs.foldl (fun state input => (Revision5.step state input).1) exhibitGuardian
    last.deadline = 1260 ∧ last.candidates.map (fun row => (row.nonce, row.opened)) =
      [("e", true), ("d", true)] := by
  decide

/-- The answer to a Hot spend of the coins `a` and `b` with an Escape of these coins, and how many rows
the guardian then has. -/
private def exhibitPair (escapeCoins : List String) : String × Nat :=
  let admit : Revision5.Command :=
    { kind := "admit", now := 1000, elapsed := 0, id := "hot", escape := "escape", nonce := "n"
      carrier := "", signature := "", claim := "", outerStale := false, seen := 1000, peer := none
      timestamp := 0, pin := 1, expiry := 1300, coins := ["a", "b"], escapeCoins, fee := 0
      hotCharge := 60, age := 0, size := 0, present := true, escapeAmount := 95, vaultAmount := 100
      refresh := false, key := "key", oversize := false, malformed := false, subordinated := false
      early := none, late := none, escapeViolation := none }
  let armed := (Revision5.step exhibitGuardian { admit with kind := "arm" }).1
  let ruled := Revision5.step armed admit
  (ruled.2.code, ruled.1.candidates.length)

/-- Exhibit: an Escape with another coin, one coin more or one coin fewer than its Hot spend is
refused and leaves no row. The same coins in another order pass. -/
theorem exhibit_an_escape_spends_the_coins_of_its_spend :
    [["a", "c"], ["a", "b", "c"], ["a"], ["b", "a"]].map exhibitPair =
      [("escape:consistency", 0), ("escape:consistency", 0), ("escape:consistency", 0),
        ("accepted", 1)] := by
  decide

end PolicyProofs
