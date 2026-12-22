import PolicyCore.Ceremony

namespace PolicyCore

/-- Ceremony-committed destination allowlist and dedicated cold Escape script. -/
structure DestinationPolicy where
  allowlist : List (List UInt8)
  escapeScript : List UInt8
  deriving DecidableEq, BEq, Repr

/-- Enforce allowlist for Hot spends and committed escape script for Escape sweeps. -/
def outputsAllowed (dp : DestinationPolicy) (cls : TxClass) (outs : List BtcCodec.TxOut) : Bool :=
  match cls with
  | .hot => dp.allowlist.isEmpty || outs.all fun o => dp.allowlist.contains o.scriptPubKey
  | .escape => !dp.escapeScript.isEmpty && outs.all fun o => o.scriptPubKey == dp.escapeScript
  | .refresh => true

/-- Cancel a held pending spend by txid during the Hold window (DUR-1 / Freeze parity).
    Under Duress PIN, arms duress silently while emitting the exact same public observation
    as under Normal PIN. -/
def stepFreeze (st : NodeState) (txid : List UInt8) (verdict : PinVerdict) (now : Nat) : StepResult :=
  let mkRef (r : Refusal) : StepResult :=
    { state := st
      obs :=
        { accepted := false
          refusal := r
          statusTag := 1
          emittedSignatures := 0
          pendingCount := st.pending.length
          remainingHotBudget := remainingHotBudget st now }
      effects := [] }
  if st.poisoned then
    mkRef .poisoned
  else if st.lockedDown then
    mkRef .lockedDown
  else if verdict == .invalid then
    mkRef .invalidPin
  else
    let isDuress := verdict == .duress
    let pending' := st.pending.filter fun p => !(p.txid == txid)
    let armed' := st.armed || isDuress
    let cutoff' :=
      match st.cutoffAt with
      | some t => some t
      | Option.none => if isDuress then some (now + st.policy.duressDelaySecs) else Option.none
    let st' := { st with pending := pending', armed := armed', cutoffAt := cutoff' }
    { state := st'
      obs :=
        { accepted := true
          refusal := .none
          statusTag := 6
          emittedSignatures := 0
          pendingCount := st'.pending.length
          remainingHotBudget := remainingHotBudget st' now }
      effects := [] }

/-- Post-horizon Lockdown Escape authorization:
    under Lockdown (and NOT Poisoned), guardians may authorize ONLY the committed Escape
    sweep paying `dp.escapeScript` within fee cap and Core dust thresholds. -/
def stepLockdownEscape
    (st : NodeState) (dp : DestinationPolicy) (txid : List UInt8)
    (outs : List BtcCodec.TxOut) (fee : Nat) (now : Nat) : StepResult :=
  let mkRef (r : Refusal) : StepResult :=
    { state := st
      obs :=
        { accepted := false
          refusal := r
          statusTag := if st.poisoned then 1 else 3
          emittedSignatures := 0
          pendingCount := st.pending.length
          remainingHotBudget := remainingHotBudget st now }
      effects := [] }
  if st.poisoned then
    mkRef .poisoned
  else if !st.lockedDown then
    mkRef .invalidShape
  else if st.policy.maxFeeSats < fee then
    mkRef .feeCapExceeded
  else if outs.isEmpty || !outputsAllowed dp .escape outs then
    mkRef .invalidShape
  else if !allAboveDust st.policy.dustRelayFee outs then
    mkRef .dustOutput
  else
    { state := st
      obs :=
        { accepted := true
          refusal := .none
          statusTag := 7
          emittedSignatures := 1
          pendingCount := st.pending.length
          remainingHotBudget := remainingHotBudget st now }
      effects := [.authorizeSign txid .escape 0] }

end PolicyCore
