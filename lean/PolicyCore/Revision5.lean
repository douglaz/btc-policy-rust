import Lean.Data.Json.FromToJson
import PolicyCore.Machine

namespace PolicyCore.Revision5

open Lean

structure Config where
  hotMaxTx : Nat
  hotMaxWindow : Nat
  hotWindow : Nat
  hold : Nat
  slack : Nat
  duressDelay : Nat
  epsilon : Nat
  deliveryHorizon : Nat
  maxAge : Nat
  refreshAge : Nat
  refreshRate : Nat
  coverage : Nat
  escapeFloor : Nat
  threshold : Nat
  selfId : Nat
  pinAttempts : Nat
  pinWindow : Nat
  pinBackoff : List Nat
  pinLockout : Nat
  deriving FromJson

/-- The federation-uniform checks of one transaction. Every honest member decides them alike. -/
inductive Violation where
  | consistency | sighash | userSignature | prevout | ownership | replacement
  | destination | change | fee | hotBudget | transactionClass
  deriving DecidableEq, FromJson, ToJson

structure Command where
  kind : String
  now : Nat
  elapsed : Nat
  id : String
  escape : String
  nonce : String
  carrier : String
  signature : String
  claim : String
  outerStale : Bool
  seen : Nat
  peer : Option Nat
  timestamp : Nat
  pin : Nat
  expiry : Nat
  coins : List String
  escapeCoins : List String
  fee : Nat
  hotCharge : Nat
  age : Nat
  size : Nat
  present : Bool
  escapeAmount : Nat
  vaultAmount : Nat
  refresh : Bool
  /-- Exact role, PSBT bytes and commitment context of the request. -/
  key : String
  oversize : Bool
  malformed : Bool
  /-- The admission reading of the subordination rule, which also refuses. -/
  subordinated : Bool
  /-- The first violation checked before the Hot cap, and the first checked after it. -/
  early : Option Violation
  late : Option Violation
  escapeViolation : Option Violation
  deriving FromJson

/-- The gate that ended one admitted request. -/
inductive Gate where
  | accepted | repeated
  | oversize | horizon | lateExpiry | lateHorizon | pinBudget | pin | malformed | preflight
  | violation (reason : Violation) | velocity | escapeViolation (reason : Violation) | coverage
  | schedule | identity | capacity
  | subordinated | refreshAge | refreshRate
  deriving DecidableEq

def Violation.code : Violation → String
  | .consistency => "consistency"
  | .sighash => "sighash"
  | .userSignature => "user_signature"
  | .prevout => "prevout"
  | .ownership => "ownership"
  | .replacement => "replacement"
  | .destination => "destination"
  | .change => "change"
  | .fee => "fee"
  | .hotBudget => "hot_tx"
  | .transactionClass => "class"

def Gate.code : Gate → String
  | .accepted => "accepted"
  | .repeated => "repeated"
  | .oversize => "oversize"
  | .horizon | .lateHorizon => "horizon"
  | .lateExpiry => "expiry"
  | .pinBudget => "pin_budget"
  | .pin => "pin"
  | .malformed => "undecodable"
  | .preflight => "preflight"
  | .violation reason => reason.code
  | .velocity => "hot_window"
  | .escapeViolation reason => "escape:" ++ reason.code
  | .coverage => "escape:" ++ Violation.transactionClass.code
  | .schedule => "schedule"
  | .identity => "identity"
  | .capacity => "capacity"
  | .subordinated => "subordinated"
  | .refreshAge => "refresh_age"
  | .refreshRate => "refresh_fee"

/-- Whether a Spend that ends here counts this node as a holder of its Carrier (`SPN-5`). -/
def Gate.stages : Gate → Bool
  | .accepted | .repeated | .lateExpiry | .lateHorizon | .pinBudget | .pin | .preflight
  | .violation .hotBudget | .velocity | .schedule | .identity | .capacity => true
  | _ => false

/-- Node-local outcomes are relayed. A policy refusal is not, except an over-cap Spend (`SPN-19`).
A Refresh relays only its acceptance and its subordination (`SPN-43`). -/
def Gate.propagates (gate : Gate) (refresh : Bool) : Bool :=
  if refresh then match gate with
    | .accepted | .repeated | .subordinated => true
    | _ => false
  else gate.stages || gate == .horizon

structure Candidate where
  id : String
  escape : String
  coins : List String
  escapeCoins : List String
  nonce : String
  carrier : String
  signature : String
  alternateClaims : List (Nat × String) := []
  expiry : Nat
  firstSeen : Nat
  fireAt : Nat
  holdAt : Nat
  duress : Bool
  holders : List Nat
  opened : Bool
  refresh : Bool
  admitted : Bool
  settled : Bool := false
  /-- The Carrier carries an acceptance, so its holder quorum opens the resident pair. -/
  accepts : Bool := false
  /-- First sight of the latest Carrier whose holder decision named this pair. -/
  decidedSeen : Nat := 0
  deriving BEq

/-- One `Accepted` answer, retained until its commitment expires (`SPN-23`). -/
structure Acceptance where
  key : String
  id : String
  escape : String
  firstSeen : Nat
  remaining : Nat
  expiry : Nat

structure State where
  config : Config
  wall : Nat := 0
  cutoff : Option Nat := none
  locked : Bool := false
  poisoned : Bool := false
  candidates : List Candidate := []
  /-- Every coordinator nonce consumed here, with its expiry. -/
  consumed : List (String × Nat) := []
  acceptances : List Acceptance := []
  charges : List HotCharge := []
  channelNonces : List (Nat × String × Nat) := []
  channelAttempts : List (Nat × Nat) := []
  released : List (String × Bool × String) := []
  pinFailures : List Nat := []
  pinLockedUntil : Nat := 0

structure Reply where
  code : String
  firstSeen : Nat
  remaining : Nat
  releaseUntil : Nat
  lockedDown : Bool
  pending : List String
  delay : Nat
  relay : Bool
  deriving ToJson

def Candidate.close (c : Candidate) (cfg : Config) : Nat :=
  min c.expiry (c.fireAt + cfg.slack)

def State.pending (s : State) : List String :=
  (s.candidates.filter fun c => c.admitted && !c.refresh && !c.settled && s.wall ≤ c.expiry).map (·.id)

def State.refreshBlocked (s : State) : Bool :=
  !s.pending.isEmpty || s.candidates.any (fun c =>
    !c.refresh && c.opened && s.wall < c.firstSeen + s.config.duressDelay)

def State.observe (s : State) (code : String) (seen remaining deadline delay : Nat := 0) : Reply :=
  ⟨code, seen, remaining, deadline, s.locked, s.pending, delay, false⟩

def State.advance (s : State) (raw : Nat) : State :=
  let now := max s.wall raw
  { s with
    wall := now
    locked := s.locked || s.cutoff.any (· ≤ now)
    charges := s.charges.filter (HotCharge.isActive s.config.hotWindow now)
    candidates := s.candidates.filter (fun c =>
      now ≤ c.expiry || (!c.refresh && c.opened &&
        now ≤ max c.firstSeen c.decidedSeen + s.config.duressDelay + s.config.slack))
    consumed := s.consumed.filter (fun row => now ≤ row.2)
    acceptances := s.acceptances.filter (fun row => now ≤ row.expiry)
    channelNonces := s.channelNonces.filter (fun row => now ≤ row.2.2 + 300)
    channelAttempts := s.channelAttempts.filter (fun row => now < row.2 + 60) }

/-- Two Carriers of one Spend commitment share their duress bit (`DUR-5`). -/
def State.pairDuress (s : State) (c : Candidate) : Bool :=
  c.duress || s.candidates.any fun row =>
    row.duress && !row.refresh && !c.id.isEmpty && row.id == c.id

def State.noteHolder (s : State) (c : Candidate) (peer : Nat) : State :=
  if c.opened || c.holders.contains peer || c.expiry ≤ s.wall then s
  else
    let holders := peer :: c.holders
    let opened := s.config.threshold ≤ holders.length
    let initial := c.firstSeen + s.config.duressDelay
    let cap := s.candidates.foldl (fun limit candidate =>
      if candidate.admitted && !candidate.refresh && !candidate.settled && s.wall ≤ candidate.close s.config then
        min limit (candidate.fireAt - s.config.epsilon)
      else limit) initial
    let duress := s.pairDuress c
    let cutoff := if opened && (duress || s.cutoff.isSome)
      then some (max s.wall (min cap (s.cutoff.getD cap)))
      else s.cutoff
    let candidates := s.candidates.map fun row =>
      if row.nonce == c.nonce then { row with holders, opened, duress := if opened then duress else row.duress }
      else if opened && row.admitted && !row.refresh && !c.escape.isEmpty && row.escape == c.escape then
        -- Selection is by Escape id. Only an accepted Carrier of this pair opens it.
        { row with
          opened := row.opened || (c.accepts && row.id == c.id)
          duress := row.duress || duress
          decidedSeen := max row.decidedSeen c.firstSeen }
      else row
    { s with
      cutoff := cutoff
      locked := s.locked || cutoff.any (· ≤ s.wall)
      candidates := candidates }

def State.chargePin (s : State) (input : Command) : State × Option Gate × Nat :=
  if input.elapsed / 1000 < s.pinLockedUntil then (s, some .pinBudget, 0)
  else if input.pin != 0 then (s, none, 0)
  else
    let failures := s.pinFailures.filter (fun seen => input.elapsed / 1000 ≤ seen + s.config.pinWindow)
    let backoff := s.config.pinBackoff
    let delay := backoff[min failures.length (backoff.length - 1)]?.getD 0
    let locked := if s.config.pinAttempts ≤ failures.length + 1 then input.elapsed / 1000 + delay + s.config.pinLockout else 0
    ({ s with pinFailures := input.elapsed / 1000 :: failures, pinLockedUntil := locked }, some .pin, delay)

def State.knows (s : State) (nonce : String) : Bool :=
  s.consumed.any (fun row => row.1 == nonce)

def State.receipt (s : State) (input : Command) : State × Reply := Id.run do
  let quiet := if input.outerStale then "stale" else "known"
  let reject := fun code => (s, s.observe code)
  if s.poisoned || s.locked then return reject quiet
  let some peer := input.peer | return reject quiet
  let some c := s.candidates.find? (fun c => c.nonce == input.nonce)
    | return reject (if s.knows input.nonce then quiet else "new")
  if c.refresh || c.opened || c.holders.contains peer || input.expiry != c.expiry then return reject quiet
  if c.expiry ≤ s.wall then return reject "retry"
  let alternate := (c.alternateClaims.find? (fun pair => pair.1 == peer)).map Prod.snd
  if c.signature == input.signature || alternate == some input.claim then
    if input.outerStale then return reject "retry"
    let next := s.noteHolder c peer
    return (next, next.observe "known")
  if input.carrier.isEmpty then return reject (if alternate.isNone then "derive" else quiet)
  if c.carrier != input.carrier || alternate.isSome then return reject quiet
  let c := { c with alternateClaims := (peer, input.claim) :: c.alternateClaims }
  let next := { s with candidates := s.candidates.map (fun row => if row.nonce == c.nonce then c else row) }
  if input.outerStale then return (next, next.observe "retry")
  let next := next.noteHolder c peer
  return (next, next.observe "known")

/-- The retained answer for this request's exact pair. -/
def State.acceptance (s : State) (input : Command) : Option Acceptance :=
  s.acceptances.find? (fun row => row.id == input.id && row.escape == input.escape)

def State.charged (s : State) (input : Command) (gate : Gate) : List HotCharge :=
  if input.refresh || gate != .accepted then s.charges
  else { txid := input.id.toUTF8.data.toList, amount := input.hotCharge,
         recordedAt := s.wall, exposed := false } :: s.charges

/-- Consume the nonce and settle what the deciding gate does with the request: whether it is
relayed, whether this node becomes a holder, and which answer it gets. -/
def State.remember (s : State) (input : Command) (gate : Gate) (duress : Bool := false)
    (delay : Nat := 0) : State × Reply :=
  let propagate := gate.propagates input.refresh
  let accepted := gate == .accepted
  let consumed := (input.nonce, input.expiry) :: s.consumed
  if !accepted && (input.refresh || !gate.stages) then
    let row := s.acceptance input
    let reply := if gate == .repeated then
        s.observe gate.code ((row.map (·.firstSeen)).getD 0) ((row.map (·.remaining)).getD 0)
      else s.observe gate.code
    ({ s with consumed }, { reply with relay := propagate })
  else
    let fireAt := s.wall + if input.refresh then 0 else s.config.hold
    let firstSeen := min s.wall input.seen
    let answer := ((if gate == .repeated then s.acceptance input else none).getD
      { key := input.key, id := input.id, escape := input.escape, firstSeen
        remaining := fireAt - firstSeen, expiry := input.expiry })
    let c : Candidate := {
      id := input.id, escape := input.escape, coins := input.coins,
      escapeCoins := input.escapeCoins, nonce := input.nonce
      signature := input.signature, carrier := input.carrier, expiry := input.expiry
      firstSeen, fireAt, holdAt := input.elapsed + 1000 * s.config.hold
      duress, holders := [s.config.selfId], opened := input.refresh, refresh := input.refresh
      admitted := accepted, accepts := accepted || gate == .repeated }
    let cutoff := s.cutoff.map fun limit =>
      if accepted && !input.refresh then max s.wall (min limit (fireAt - s.config.epsilon)) else limit
    let next := { s with
      consumed
      candidates := c :: s.candidates
      acceptances := if c.accepts && !s.acceptances.any (·.key == input.key)
        then { answer with key := input.key } :: s.acceptances else s.acceptances
      charges := s.charged input gate
      cutoff := cutoff
      locked := s.locked || cutoff.any (· ≤ s.wall) }
    (next, { next.observe gate.code answer.firstSeen answer.remaining (delay := delay) with relay := propagate })

/-- The gates that leave the nonce unused. `seen` is this node's effective admission time. -/
def State.ingressGate (s : State) (input : Command) : String :=
  if s.locked || s.poisoned then "lockdown"
  else if input.nonce.isEmpty then "nonce"
  else if input.expiry ≤ min s.wall input.seen || input.now + s.config.maxAge < input.expiry then "expiry"
  else if s.knows input.nonce then "replay"
  else if 4096 ≤ s.consumed.length then "nonce_capacity"
  else "ok"

/-- Gates 9 and 10: they end the request before any PIN or backend work. -/
def State.entryGate (s : State) (input : Command) : Option Gate :=
  if input.oversize then some .oversize
  else if !input.refresh && input.expiry < min s.wall input.seen + s.config.deliveryHorizon then some .horizon
  else none

def State.ingress (s : State) (input : Command) : State × Reply :=
  let input := { input with seen := s.wall }
  let gate := s.ingressGate input
  let code := if gate != "ok" then gate
    else match s.entryGate input with
      | some gate => gate.code
      | none => if input.refresh && s.refreshBlocked then "subordinated" else "ok"
  (s, s.observe code (seen := s.wall))

/-- Clocks read again after the slow work. The node has recorded an intent by now. -/
def State.lateGate (s : State) (input : Command) : Option Gate :=
  if input.expiry ≤ s.wall then some .lateExpiry
  else if !input.refresh && input.expiry < s.wall + s.config.deliveryHorizon then some .lateHorizon
  else none

/-- The first policy violation of the principal transaction, in `SPN-26` order. -/
def Command.violation (input : Command) (cfg : Config) : Option Violation :=
  input.early.or ((if cfg.hotMaxTx < input.hotCharge then some .hotBudget else none).or input.late)

def State.retained (s : State) (input : Command) : Bool :=
  !input.key.isEmpty && s.acceptances.any (fun row => row.key == input.key)

/-- The registered pair both commitments name, so changed PSBT bytes cannot charge it again. -/
def State.resident (s : State) (input : Command) : Bool :=
  s.candidates.any (fun c => c.admitted && !c.refresh && !c.settled && c.id == input.id && c.escape == input.escape)

def State.taken (s : State) (input : Command) : Bool :=
  input.id == input.escape || s.candidates.any (fun c => c.admitted && (c.id == input.id || c.escape == input.id ||
    (!input.escape.isEmpty && (c.id == input.escape || c.escape == input.escape))))

def State.full (s : State) : Bool :=
  1024 ≤ s.candidates.countP (fun c => c.admitted && s.wall ≤ c.expiry)

def State.ruleSpend (s : State) (input : Command) : Gate :=
  if input.malformed then .malformed
  else if s.retained input then .repeated
  else if !input.present then .preflight
  else match input.violation s.config with
    | some reason => .violation reason
    | none =>
      if !s.resident input &&
          s.config.hotMaxWindow < activeHotSpend s.config.hotWindow s.wall s.charges + input.hotCharge then .velocity
      else match input.escapeViolation with
        | some reason => .escapeViolation reason
        | none =>
          if input.escapeAmount * 100 < input.vaultAmount * s.config.coverage then .coverage
          else if s.resident input then .repeated
          else if input.expiry < s.wall + s.config.hold + s.config.slack then .schedule
          else if s.taken input then .identity
          else if s.full then .capacity
          else .accepted

def State.ruleRefresh (s : State) (input : Command) : Gate :=
  if input.malformed then .malformed
  else if input.subordinated || s.refreshBlocked || s.cutoff.isSome then .subordinated
  else if s.retained input then .repeated
  else if !input.present then .preflight
  else match input.violation s.config with
    | some reason => .violation reason
    | none =>
      if input.age < s.config.refreshAge then .refreshAge
      else if s.config.refreshRate * input.size < input.fee then .refreshRate
      else if s.taken input then .identity
      else if s.full then .capacity
      else .accepted

/-- Rule on one request. A relaying peer is counted afterwards, by its `receipt`. -/
def State.admit (s : State) (input : Command) : State × Reply :=
  let gate := s.ingressGate input
  let duress := input.pin == 2
  if gate != "ok" then (s, s.observe gate)
  else match s.entryGate input with
    | some gate => s.remember input gate
    | none => match s.lateGate input with
      | some gate => s.remember input gate duress
      | none =>
        if input.refresh then s.remember input (s.ruleRefresh input)
        else match s.chargePin input with
          | (charged, some gate, delay) => charged.remember input gate duress delay
          | (charged, none, _) => charged.remember input (charged.ruleSpend input) duress

def State.deadline (s : State) (c : Candidate) (escape : Bool) : Nat :=
  if escape then s.cutoff.getD 0 + s.config.slack else c.close s.config

/-- A settled pair releases no Hot spend and no Refresh again. Its Escape stays due until the window
closes, so an eviction or a reorganization is answered with another send (`SPN-39`, `DUR-31`). -/
def State.eligible (s : State) (c : Candidate) (escape : Bool) (elapsed : Nat) : Bool :=
  c.admitted && c.opened && !s.poisoned && s.wall ≤ s.deadline c escape &&
    if escape then s.locked && c.duress && s.cutoff.isSome
    else !c.settled && !s.locked && s.cutoff.isNone && c.fireAt ≤ s.wall &&
      (if c.refresh then !s.refreshBlocked else c.holdAt ≤ elapsed)

def Candidate.inputs (c : Candidate) (escape : Bool) : List String :=
  if escape then c.escapeCoins else c.coins

def State.maySign (s : State) (c : Candidate) (escape : Bool) (id : String) : Bool :=
  (c.inputs escape).all fun point => !(s.released.any fun (prior, branch, owner) =>
    point == prior && branch == escape && owner != id)

def State.release (s : State) (input : Command) : State × Reply := Id.run do
  let reject := fun code => (s, s.observe code)
  let some c := s.candidates.find? (fun c => c.admitted && (c.id == input.id || c.escape == input.id))
    | return reject "unknown"
  let escape := c.escape == input.id
  if !s.eligible c escape input.elapsed || !input.present then return reject "waiting"
  if escape && (input.escapeAmount * 100 < input.vaultAmount * s.config.coverage ||
      input.fee < input.size * s.config.escapeFloor) then return reject "waiting"
  if !s.maySign c escape input.id then return reject "equivocation"
  let entries := (c.inputs escape).filterMap fun point =>
    let row := (point, escape, input.id)
    if s.released.contains row then none else some row
  let next := { s with released := entries ++ s.released }
  return (next, next.observe "release" (deadline := s.deadline c escape))

/-- A below-relay-fee Escape may leave only as an export to the provisioned operator, strictly
after the concealment horizon and inside the Escape window (`DUR-38`). -/
def State.exportWindow (s : State) : Bool :=
  s.cutoff.any fun start =>
    start + s.config.deliveryHorizon < s.wall && s.wall ≤ start + s.config.slack

def State.exportParent (s : State) (input : Command) : State × Reply :=
  let released := (s.release input).2
  if released.code == "release" && s.exportWindow &&
      s.candidates.any (fun c => c.admitted && c.escape == input.id) then
    (s, { released with code := "export" })
  else (s, s.observe "waiting")

def State.channel (s : State) (input : Command) : State × Reply := Id.run do
  let some peer := input.peer | return (s, s.observe "unknown_sender")
  if s.channelAttempts.countP (fun row => row.1 == peer) ≥ 600 then
    return (s, s.observe "channel_quota")
  let s := { s with channelAttempts := (peer, s.wall) :: s.channelAttempts }
  if input.timestamp + 300 < s.wall || s.wall + 60 < input.timestamp then return (s, s.observe "stale")
  if s.channelNonces.any (fun (sender, nonce, _) => sender == peer && nonce == input.nonce) then
    return (s, s.observe "channel_replay")
  let next := { s with channelNonces := (peer, input.nonce, input.timestamp) :: s.channelNonces }
  return (next, next.observe "ok")

def step (prior : State) (input : Command) : State × Reply :=
  let s := prior.advance input.now
  match input.kind with
  | "ingress" => s.ingress input
  | "admit" => s.admit input
  | "receipt" => s.receipt input
  | "release" => s.release input
  | "export" => s.exportParent input
  | "channel" => s.channel input
  | "settle" =>
    let next := { s with candidates := s.candidates.map fun c =>
      if c.id == input.id || c.escape == input.id then { c with settled := true } else c }
    (next, next.observe "ok")
  | "latch" =>
    let next := { s with locked := true }
    (next, next.observe "lockdown")
  | "poison" =>
    let next := { s with poisoned := true, locked := true }
    (next, next.observe "lockdown")
  | "tick" => (s, s.observe "ok")
  | _ => (prior, prior.observe "malformed")

end PolicyCore.Revision5
