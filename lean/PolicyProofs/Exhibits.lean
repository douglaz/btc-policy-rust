import PolicyCore
import PolicyProofs.SafetyProofs
import PolicyProofs.SilenceProofs
import PolicyProofs.FederationProofs
import PolicyProofs.FedTraceProofs
import PolicyProofs.CeremonyProofs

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

end PolicyProofs
