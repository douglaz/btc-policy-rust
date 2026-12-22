import BtcCodec

namespace PolicyCore

/-- Result of constant-time Argon2id PIN verification performed in Rust.
    Raw PIN bytes never cross the FFI boundary into the Lean runtime. -/
inductive PinVerdict where
  | invalid
  | normal
  | duress
  deriving DecidableEq, BEq, Repr

/-- Protocol v2 transaction classes handled by the guardian policy engine. -/
inductive TxClass where
  | hot
  | escape
  | refresh
  deriving DecidableEq, BEq, Repr

/-- Deterministic refusal codes matching Protocol v2 ordering (SPN-26 / POL-6 / CHN-19). -/
inductive Refusal where
  | none
  | lockedDown
  | poisoned
  | invalidPin
  | feeCapExceeded
  | hotPerTxExceeded
  | hotWindowExceeded
  | dustOutput
  | invalidShape
  | refreshSubordinated
  deriving DecidableEq, BEq, Repr

/-- Immutable vault policy parameters sealed at ceremony time. -/
structure Policy where
  hotMaxTx : Nat
  hotMaxWindow : Nat
  hotWindowSecs : Nat
  maxFeeSats : Nat
  holdSecs : Nat
  duressDelaySecs : Nat
  dustRelayFee : Nat := BtcCodec.dustRelayFee
  deriving DecidableEq, BEq, Repr

/-- Rolling Hot velocity charge recorded on admission (exposed flips true on signature release). -/
structure HotCharge where
  txid : List UInt8
  amount : Nat
  recordedAt : Nat
  exposed : Bool
  deriving DecidableEq, BEq, Repr

/-- Staged spend waiting for its Hold timer or duress horizon. -/
structure PendingSpend where
  txid : List UInt8
  txClass : TxClass
  outflow : Nat
  fee : Nat
  admittedAt : Nat
  releaseAt : Nat
  duressTrack : Bool
  deriving DecidableEq, BEq, Repr

/-- Persistent guardian node state (immutable for O(1) speculative prepare/rollback). -/
structure NodeState where
  policy : Policy
  lockedDown : Bool := false
  poisoned : Bool := false
  armed : Bool := false
  cutoffAt : Option Nat := Option.none
  chainHeight : Nat := 0
  hotLedger : List HotCharge := []
  pending : List PendingSpend := []
  deriving DecidableEq, BEq, Repr

/-- Events processed by the verified guardian state machine. -/
inductive Action where
  | signRequest
      (txid : List UInt8)
      (txClass : TxClass)
      (outputs : List BtcCodec.TxOut)
      (fee : Nat)
      (verdict : PinVerdict)
      (now : Nat)
  | tick (now : Nat)
  | chainReorg (newHeight : Nat) (evictedTxids : List (List UInt8)) (now : Nat)
  | poison
  deriving DecidableEq, BEq, Repr

/-- Externally observable public response emitted on every step. -/
structure PublicObs where
  accepted : Bool
  refusal : Refusal
  statusTag : Nat
  emittedSignatures : Nat
  pendingCount : Nat
  remainingHotBudget : Nat
  deriving DecidableEq, BEq, Repr

/-- Internal authority effects executed by the Rust signing layer. -/
inductive Effect where
  | authorizeSign (txid : List UInt8) (txClass : TxClass) (hotCharge : Nat)
  | enterLockdown
  deriving DecidableEq, BEq, Repr

structure StepResult where
  state : NodeState
  obs : PublicObs
  effects : List Effect
  deriving DecidableEq, BEq, Repr

def Refusal.toCode : Refusal → UInt8
  | .none => 0
  | .lockedDown => 1
  | .poisoned => 2
  | .invalidPin => 3
  | .feeCapExceeded => 4
  | .hotPerTxExceeded => 5
  | .hotWindowExceeded => 6
  | .dustOutput => 7
  | .invalidShape => 8
  | .refreshSubordinated => 9

def PinVerdict.ofCode : UInt8 → Option PinVerdict
  | 0 => some .invalid
  | 1 => some .normal
  | 2 => some .duress
  | _ => Option.none

def TxClass.ofCode : UInt8 → Option TxClass
  | 0 => some .hot
  | 1 => some .escape
  | 2 => some .refresh
  | _ => Option.none

def TxClass.toCode : TxClass → UInt8
  | .hot => 0
  | .escape => 1
  | .refresh => 2

def NodeState.initial (policy : Policy) : NodeState :=
  { policy := policy }

end PolicyCore
