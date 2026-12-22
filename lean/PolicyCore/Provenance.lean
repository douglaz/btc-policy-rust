import PolicyCore.Federation

namespace PolicyCore

/-- A guardian signing receipt binding a specific `(txid, sighash)` and `TxClass`. -/
structure SignatureReceipt where
  guardianId : Nat
  txid : List UInt8
  txClass : TxClass
  sighash : List UInt8
  deriving DecidableEq, BEq, Repr

/-- Deduplicate guardian IDs preserving order. -/
def dedupIds : List Nat → List Nat
  | [] => []
  | x :: rest =>
      let tail := dedupIds rest
      if tail.contains x then tail else x :: tail

/-- Extract distinct known guardian IDs whose receipts match `(txid, sighash)`. -/
def matchingGuardianIds
    (known : List Nat) (txid sighash : List UInt8) (rs : List SignatureReceipt) : List Nat :=
  let raw := rs.filterMap fun r =>
    if known.contains r.guardianId && r.txid == txid && r.sighash == sighash then
      some r.guardianId
    else
      Option.none
  dedupIds raw

/-- True iff at least `threshold` distinct known guardians signed `(txid, sighash)`. -/
def validQuorum
    (threshold : Nat) (known : List Nat) (txid sighash : List UInt8)
    (rs : List SignatureReceipt) : Bool :=
  decide (threshold ≤ (matchingGuardianIds known txid sighash rs).length)

end PolicyCore
