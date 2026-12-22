import PolicyCore.EscapeFreeze

namespace PolicyCore

/-- Guardian signing log binding each released `txid` to a single unique `sighash`. -/
abbrev SignLog := List (List UInt8 × List UInt8)

/-- Look up whether `txid` already has a recorded sighash in `log`. -/
def lookupSighash (txid : List UInt8) : SignLog → Option (List UInt8)
  | [] => Option.none
  | (t, sh) :: rest => if t == txid then some sh else lookupSighash txid rest

/-- Record `(txid, sighash)` iff `txid` has never been signed with a different sighash.
    Returns `(accepted, updatedLog)`. -/
def recordSigIfConsistent (log : SignLog) (txid sighash : List UInt8) : Bool × SignLog :=
  match lookupSighash txid log with
  | Option.none => (true, (txid, sighash) :: log)
  | some prev =>
      if prev == sighash then (true, log)
      else (false, log)

/-- No-equivocation invariant: no two entries in `log` bind the same `txid` to different sighashes. -/
def NoEquivocation (log : SignLog) : Prop :=
  ∀ t sh1 sh2, (t, sh1) ∈ log → (t, sh2) ∈ log → sh1 = sh2

end PolicyCore
