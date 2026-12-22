import PolicyCore.Machine

namespace PolicyCore

/-- Fixed padded wire length for inter-node carrier frames (NCH-21). -/
def carrierWireBytes : Nat := 512

/-- Inter-node carrier signal kinds carried inside constant-size padded frames. -/
inductive CarrierKind where
  | heartbeat
  | duressArm (cutoffAt : Nat)
  | lockdown
  deriving DecidableEq, BEq, Repr

/-- Constant-size padded carrier envelope exchanged between federation guardians. -/
structure CarrierFrame where
  senderId : Nat
  epoch : Nat
  kind : CarrierKind
  payload : List UInt8
  deriving DecidableEq, BEq, Repr

/-- Pad or truncate payload bytes to exact fixed `carrierWireBytes` (NCH-21). -/
def padCarrierBytes (raw : List UInt8) : List UInt8 :=
  let trimmed := raw.take carrierWireBytes
  trimmed ++ List.replicate (carrierWireBytes - trimmed.length) 0

/-- Construct a canonical fixed-size carrier frame for wire transmission. -/
def encodeCarrierFrame (senderId epoch : Nat) (kind : CarrierKind) : List UInt8 :=
  let tag : UInt8 :=
    match kind with
    | .heartbeat => 0
    | .duressArm _ => 1
    | .lockdown => 2
  let header : List UInt8 :=
    [tag, (senderId % 256).toUInt8, (epoch % 256).toUInt8]
  padCarrierBytes header

/-- Apply an authenticated peer carrier frame to one guardian state.
    Duress arming propagates irreversibly; lockdown propagates irreversibly;
    heartbeat leaves state untouched. -/
def applyCarrier (st : NodeState) (frame : CarrierFrame) : NodeState :=
  if st.poisoned then st
  else
    match frame.kind with
    | .heartbeat => st
    | .duressArm peerCutoff =>
        let cutoff' :=
          match st.cutoffAt with
          | some t => some (Nat.min t peerCutoff)
          | Option.none => some peerCutoff
        { st with armed := true, cutoffAt := cutoff' }
    | .lockdown =>
        { st with armed := true, lockedDown := true, pending := [] }

/-- Immutable t-of-n federation configuration. -/
structure FedConfig where
  threshold : Nat
  totalNodes : Nat
  policy : Policy
  deriving DecidableEq, BEq, Repr

/-- Multi-node federation state: ordered list of guardian `NodeState`s. -/
structure FedState where
  config : FedConfig
  nodes : List NodeState
  deriving DecidableEq, BEq, Repr

def FedState.initial (cfg : FedConfig) : FedState :=
  { config := cfg
    nodes := List.replicate cfg.totalNodes (NodeState.initial cfg.policy) }

/-- Broadcast one action across all guardians in a federation, returning
    updated states, per-node public observations, and per-node authority effects. -/
def stepBroadcast (nodes : List NodeState) (a : Action) :
    List NodeState × List PublicObs × List (List Effect) :=
  match nodes with
  | [] => ([], [], [])
  | st :: rest =>
      let r := step st a
      let (sts', obss, effss) := stepBroadcast rest a
      (r.state :: sts', r.obs :: obss, r.effects :: effss)

/-- Count how many guardians are currently armed in duress state. -/
def armedCount : List NodeState → Nat
  | [] => 0
  | st :: rest => (if st.armed then 1 else 0) + armedCount rest

/-- Whether an effect list contains at least one Hot signing authorization. -/
def hasHotAuth : List Effect → Bool
  | [] => false
  | .authorizeSign _ .hot _ :: _ => true
  | _ :: rest => hasHotAuth rest

/-- Count how many guardians emitted a Hot signing authorization on a step. -/
def countHotAuthNodes : List (List Effect) → Nat
  | [] => 0
  | effs :: rest => (if hasHotAuth effs then 1 else 0) + countHotAuthNodes rest

/-- True when a t-of-n federation reaches signing quorum for a Hot transaction. -/
def hotQuorumReached (threshold : Nat) (effss : List (List Effect)) : Bool :=
  decide (threshold ≤ countHotAuthNodes effss)

/-- Check BIP-68 relative locktime nSequence for timelocked Recovery spends:
    must be non-final, disable-flag clear, block-based, and >= required CSV blocks. -/
def recoverySequenceMatchesLock (csvBlocks : Nat) (nSequence : Nat) : Bool :=
  let disableBit := (nSequence / 2147483648) % 2
  let typeBit := (nSequence / 4194304) % 2
  let masked := nSequence % 65536
  decide (disableBit = 0) && decide (typeBit = 0) && decide (csvBlocks ≤ masked)

end PolicyCore
