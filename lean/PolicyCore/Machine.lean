import PolicyCore.Types

namespace PolicyCore

/-- Sum of output values (in satoshis). -/
def sumOutputs : List BtcCodec.TxOut → Nat
  | [] => 0
  | o :: rest => o.amount + sumOutputs rest

/-- Whether every output meets Bitcoin Core's script-specific dust threshold (CHN-19). -/
def allAboveDust (relay : Nat) : List BtcCodec.TxOut → Bool
  | [] => true
  | o :: rest => BtcCodec.aboveDust relay o && allAboveDust relay rest

/-- Whether a HotCharge is active in the inclusive rolling window at wall time `now`. -/
def HotCharge.isActive (windowSecs now : Nat) (c : HotCharge) : Bool :=
  decide (now ≤ c.recordedAt + windowSecs)

/-- Total active Hot velocity spend in `ledger` at wall time `now`. -/
def activeHotSpend (windowSecs now : Nat) : List HotCharge → Nat
  | [] => 0
  | c :: rest =>
      (if c.isActive windowSecs now then c.amount else 0) + activeHotSpend windowSecs now rest

/-- Remaining Hot velocity budget at wall time `now`. -/
def remainingHotBudget (st : NodeState) (now : Nat) : Nat :=
  st.policy.hotMaxWindow - activeHotSpend st.policy.hotWindowSecs now st.hotLedger

/-- Whether a node's duress concealment horizon has been reached at `now`. -/
def cutoffReached (st : NodeState) (now : Nat) : Bool :=
  match st.cutoffAt with
  | Option.none => false
  | some t => decide (t ≤ now)

/-- Reorg/eviction pruning: exposed charges ALWAYS survive eviction within the window;
    unexposed reservations are only pruned once already expired (no longer active at `now`). -/
def pruneOnReorg (windowSecs now : Nat) (evicted : List (List UInt8)) : List HotCharge → List HotCharge
  | [] => []
  | c :: rest =>
      let keep := c.exposed || c.isActive windowSecs now || !evicted.contains c.txid
      if keep then c :: pruneOnReorg windowSecs now evicted rest
      else pruneOnReorg windowSecs now evicted rest

/-- Promote exposed flag on ledger entries whose txid was just released for signing. -/
def markExposed (releasedTxids : List (List UInt8)) : List HotCharge → List HotCharge
  | [] => []
  | c :: rest =>
      let c' := if releasedTxids.contains c.txid then { c with exposed := true } else c
      c' :: markExposed releasedTxids rest

/-- Evaluate a sign request following Protocol v2 refusal precedence (SPN-26 / POL-6 / POL-11 / CHN-19):
    poison -> lockdown -> PIN -> policy checks (fee cap, Hot caps, refresh subordination) -> shape/dust. -/
def stepSign
    (st : NodeState)
    (txid : List UInt8)
    (txClass : TxClass)
    (outputs : List BtcCodec.TxOut)
    (fee : Nat)
    (verdict : PinVerdict)
    (now : Nat) : StepResult :=
  let rem := remainingHotBudget st now
  let mkRefusal (r : Refusal) : StepResult :=
    { state := st
      obs :=
        { accepted := false
          refusal := r
          statusTag := 1
          emittedSignatures := 0
          pendingCount := st.pending.length
          remainingHotBudget := rem }
      effects := [] }
  if st.poisoned then
    mkRefusal .poisoned
  else if st.lockedDown then
    mkRefusal .lockedDown
  else if verdict == .invalid then
    mkRefusal .invalidPin
  else if st.policy.maxFeeSats < fee then
    mkRefusal .feeCapExceeded
  else
    let outflow := sumOutputs outputs
    let hotCharge := outflow + fee
    if txClass == .hot && st.policy.hotMaxTx < hotCharge then
      mkRefusal .hotPerTxExceeded
    else if txClass == .hot && st.policy.hotMaxWindow < activeHotSpend st.policy.hotWindowSecs now st.hotLedger + hotCharge then
      mkRefusal .hotWindowExceeded
    else if txClass == .refresh && !st.pending.isEmpty then
      mkRefusal .refreshSubordinated
    else if outputs.isEmpty then
      mkRefusal .invalidShape
    else if !allAboveDust st.policy.dustRelayFee outputs then
      mkRefusal .dustOutput
    else
      let isDuress := verdict == .duress
      let pendingItem : PendingSpend :=
        { txid := txid
          txClass := txClass
          outflow := outflow
          fee := fee
          admittedAt := now
          releaseAt := now + st.policy.holdSecs
          duressTrack := isDuress }
      let ledger' :=
        if txClass == .hot then
          { txid := txid, amount := hotCharge, recordedAt := now, exposed := false } :: st.hotLedger
        else
          st.hotLedger
      let armed' := st.armed || isDuress
      let cutoff' :=
        match st.cutoffAt with
        | some t => some t
        | Option.none => if isDuress then some (now + st.policy.duressDelaySecs) else Option.none
      let st' : NodeState :=
        { st with
          armed := armed'
          cutoffAt := cutoff'
          hotLedger := ledger'
          pending := pendingItem :: st.pending }
      { state := st'
        obs :=
          { accepted := true
            refusal := .none
            statusTag := 0
            emittedSignatures := 0
            pendingCount := st'.pending.length
            remainingHotBudget := remainingHotBudget st' now }
        effects := [] }

/-- Split pending spends into matured-ready vs still-waiting at wall time `now`. -/
def splitMatured (now : Nat) : List PendingSpend → List PendingSpend × List PendingSpend
  | [] => ([], [])
  | p :: rest =>
      let (ready, waiting) := splitMatured now rest
      if p.releaseAt ≤ now then (p :: ready, waiting) else (ready, p :: waiting)

/-- Build signing effects for matured spends (never authorizing Hot when armed). -/
def releaseEffects (armed : Bool) : List PendingSpend → List Effect
  | [] => []
  | p :: rest =>
      let restEffs := releaseEffects armed rest
      if p.duressTrack || (armed && p.txClass == .hot) then
        restEffs
      else
        Effect.authorizeSign p.txid p.txClass (if p.txClass == .hot then p.outflow + p.fee else 0) :: restEffs

def releasedTxids : List Effect → List (List UInt8)
  | [] => []
  | .authorizeSign txid _ _ :: rest => txid :: releasedTxids rest
  | .enterLockdown :: rest => releasedTxids rest

/-- Advance node clock: triggers Lockdown at/after duress horizon, otherwise releases matured non-duress spends. -/
def stepTick (st : NodeState) (now : Nat) : StepResult :=
  if st.poisoned then
    { state := st
      obs :=
        { accepted := false
          refusal := .poisoned
          statusTag := 1
          emittedSignatures := 0
          pendingCount := st.pending.length
          remainingHotBudget := remainingHotBudget st now }
      effects := [] }
  else if st.lockedDown then
    { state := st
      obs :=
        { accepted := false
          refusal := .lockedDown
          statusTag := 3
          emittedSignatures := 0
          pendingCount := st.pending.length
          remainingHotBudget := remainingHotBudget st now }
      effects := [] }
  else if st.armed && cutoffReached st now then
    let st' := { st with lockedDown := true, pending := [] }
    { state := st'
      obs :=
        { accepted := false
          refusal := .lockedDown
          statusTag := 3
          emittedSignatures := 0
          pendingCount := 0
          remainingHotBudget := remainingHotBudget st' now }
      effects := [.enterLockdown] }
  else
    let (ready, waiting) := splitMatured now st.pending
    let effs := releaseEffects st.armed ready
    let ledger' := markExposed (releasedTxids effs) st.hotLedger
    let st' := { st with pending := waiting, hotLedger := ledger' }
    { state := st'
      obs :=
        { accepted := true
          refusal := .none
          statusTag := if effs.isEmpty then 4 else 2
          emittedSignatures := effs.length
          pendingCount := st'.pending.length
          remainingHotBudget := remainingHotBudget st' now }
      effects := effs }

/-- Handle chain tip rollback/eviction without amplifying remaining Hot velocity budget. -/
def stepReorg (st : NodeState) (newHeight : Nat) (evicted : List (List UInt8)) (now : Nat) : StepResult :=
  if st.poisoned then
    { state := st
      obs :=
        { accepted := false
          refusal := .poisoned
          statusTag := 1
          emittedSignatures := 0
          pendingCount := st.pending.length
          remainingHotBudget := remainingHotBudget st now }
      effects := [] }
  else
    let ledger' := pruneOnReorg st.policy.hotWindowSecs now evicted st.hotLedger
    let st' := { st with chainHeight := newHeight, hotLedger := ledger' }
    { state := st'
      obs :=
        { accepted := true
          refusal := .none
          statusTag := 5
          emittedSignatures := 0
          pendingCount := st'.pending.length
          remainingHotBudget := remainingHotBudget st' now }
      effects := [] }

/-- Latch permanent fail-closed poison state (DUR-9). -/
def stepPoison (st : NodeState) : StepResult :=
  let st' := { st with poisoned := true, lockedDown := true, pending := [] }
  { state := st'
    obs :=
      { accepted := false
        refusal := .poisoned
        statusTag := 1
        emittedSignatures := 0
        pendingCount := 0
        remainingHotBudget := 0 }
    effects := [] }

/-- Total, panic-free guardian transition function executed directly by Rust via FFI. -/
def step (st : NodeState) : Action → StepResult
  | .signRequest txid txClass outputs fee verdict now =>
      stepSign st txid txClass outputs fee verdict now
  | .tick now =>
      stepTick st now
  | .chainReorg newHeight evicted now =>
      stepReorg st newHeight evicted now
  | .poison =>
      stepPoison st

/-- Run a sequence of actions collecting every emitted public observation. -/
def runObs (st : NodeState) : List Action → List PublicObs
  | [] => []
  | a :: rest =>
      let res := step st a
      res.obs :: runObs res.state rest

end PolicyCore
