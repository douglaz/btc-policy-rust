import PolicyCore
import PolicyProofs.SafetyProofs
import PolicyProofs.SilenceProofs
import PolicyProofs.FederationProofs
import PolicyProofs.FedTraceProofs
import PolicyProofs.CeremonyProofs
import PolicyProofs.Revision5Proofs

namespace PolicyProofs

open PolicyCore

private def exhibitPolicy : Policy :=
  { hotMaxTx := 50000
    hotMaxWindow := 100000
    hotWindowSecs := 3600
    maxFeeSats := 5000
    holdSecs := 600
    duressDelaySecs := 1800
    dustRelayFee := BtcCodec.dustRelayFee }

private def exhibitP2wpkh : List UInt8 :=
  [0x00, 0x14] ++ List.replicate 20 0x11

/-- Exhibit 1 (Non-Vacuity of SPN-26): Concrete dual-fault request (fee 6000 > 5000 AND
    100-sat dust output) deterministically returns `Refusal.feeCapExceeded` (not `dustOutput`). -/
theorem exhibit_spn26_dual_fault_fee_first :
    (step (NodeState.initial exhibitPolicy)
      (.signRequest [1] .hot [{ amount := 100, scriptPubKey := exhibitP2wpkh }] 6000 .normal 1000)).obs.refusal
      = .feeCapExceeded := by
  decide

/-- Exhibit 2 (Non-Vacuity of BIP-68 CSV Recovery Lock): Concrete checks for csv=144
    confirming 144 passes while 143, disable-bit (bit 31), and time-bit (bit 22) all fail. -/
theorem exhibit_csv_144_accepts_and_rejects :
    recoverySequenceMatchesLock 144 144 = true ∧
    recoverySequenceMatchesLock 144 143 = false ∧
    recoverySequenceMatchesLock 144 2147483792 = false ∧
    recoverySequenceMatchesLock 144 4194448 = false := by
  decide

/-- Exhibit 3 (Non-Vacuity of Law 1 Twin Federation SILENCE): Concrete 5-node twin federation
    running a pre-horizon Hot spend under Normal vs Duress PIN emits identical `PublicObs`. -/
theorem exhibit_3of5_twin_pre_horizon_silence :
    let init := List.replicate 5 (NodeState.initial exhibitPolicy)
    let act := Action.signRequest [7] .hot [{ amount := 10000, scriptPubKey := exhibitP2wpkh }] 500 .normal 1000
    (stepBroadcast init act).2.1 = (stepBroadcast init (swapPin act)).2.1 := by
  decide

/-- Exhibit 4 (Non-Vacuity of 3-of-5 Duress Blocking Minority): Concrete 3-of-5 federation with
    3 armed nodes (blocking minority = 5 - 3 + 1 = 3) returns `hotQuorumReached 3 = false`. -/
theorem exhibit_3of5_armed_minority_blocks_quorum :
    let armedNode := { NodeState.initial exhibitPolicy with armed := true }
    let freshNode := NodeState.initial exhibitPolicy
    let fed := [armedNode, armedNode, armedNode, freshNode, freshNode]
    hotQuorumReached 3 (stepBroadcast fed (.tick 2000)).2.2 = false := by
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

/-- Exhibit 5: a decision every 50 seconds moves `T` for as long as they come, and the rows of the
earlier ones still leave 70 seconds after their own. -/
theorem exhibit_repeated_decisions_keep_no_old_row :
    let inputs := [("a", 1000), ("b", 1050), ("c", 1100), ("d", 1150), ("e", 1200)].flatMap
      fun row => exhibitDecision row.1 row.2
    let last := inputs.foldl (fun state input => (Revision5.step state input).1) exhibitGuardian
    last.deadline = 1260 ∧ last.candidates.map (fun row => (row.nonce, row.opened)) =
      [("e", true), ("d", true)] := by
  decide

end PolicyProofs
