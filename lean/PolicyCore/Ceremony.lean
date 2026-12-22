import PolicyCore.Provenance

namespace PolicyCore

/-- Formal ceremony configuration model checked at vault sealing time. -/
structure CeremonyParams where
  threshold : Nat
  totalGuardians : Nat
  recoveryCsvBlocks : Nat
  policy : Policy
  deriving DecidableEq, BEq, Repr

/-- Validity predicate for a sealed t-of-n vault ceremony. -/
def CeremonyParams.isValid (c : CeremonyParams) : Bool :=
  decide (1 ≤ c.threshold) &&
  decide (c.threshold ≤ c.totalGuardians) &&
  decide (c.totalGuardians ≤ 16) &&
  decide (1 ≤ c.recoveryCsvBlocks) &&
  decide (c.recoveryCsvBlocks ≤ 65535)

/-- Minimum number of duress-armed guardians required to permanently block Hot signing quorum. -/
def CeremonyParams.blockingMinority (c : CeremonyParams) : Nat :=
  c.totalGuardians - c.threshold + 1

/-- Multi-step sequential execution of a list of actions over a guardian state. -/
def stepTrace (st : NodeState) : List Action → NodeState × List PublicObs × List (List Effect)
  | [] => (st, [], [])
  | a :: rest =>
      let r := step st a
      let (stFinal, obss, effss) := stepTrace r.state rest
      (stFinal, r.obs :: obss, r.effects :: effss)

end PolicyCore
