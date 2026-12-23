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
  deriving FromJson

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
  deriving BEq

structure State where
  config : Config
  wall : Nat := 0
  cutoff : Option Nat := none
  locked : Bool := false
  poisoned : Bool := false
  candidates : List Candidate := []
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
      now ≤ c.expiry ||
        (!c.refresh && c.opened && now ≤ c.firstSeen + s.config.duressDelay + s.config.slack))
    channelNonces := s.channelNonces.filter (fun row => now ≤ row.2.2 + 300)
    channelAttempts := s.channelAttempts.filter (fun row => now < row.2 + 60) }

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
    let cutoff := if opened && (c.duress || s.cutoff.isSome)
      then some (max s.wall (min cap (s.cutoff.getD cap)))
      else s.cutoff
    let candidates := s.candidates.map fun row =>
      if row.nonce == c.nonce then { row with holders, opened } else row
    { s with
      cutoff := cutoff
      locked := s.locked || cutoff.any (· ≤ s.wall)
      candidates := candidates }

def State.chargePin (s : State) (input : Command) : State × String × Nat :=
  if input.elapsed / 1000 < s.pinLockedUntil then (s, "pin_budget", 0)
  else if input.pin != 0 then (s, "ok", 0)
  else
    let failures := s.pinFailures.filter (fun seen => input.elapsed / 1000 ≤ seen + s.config.pinWindow)
    let backoff := s.config.pinBackoff
    let delay := backoff[min failures.length (backoff.length - 1)]?.getD 0
    let locked := if s.config.pinAttempts ≤ failures.length + 1 then input.elapsed / 1000 + delay + s.config.pinLockout else 0
    ({ s with pinFailures := input.elapsed / 1000 :: failures, pinLockedUntil := locked }, "pin", delay)

def State.receipt (s : State) (input : Command) : State × Reply := Id.run do
  let quiet := if input.outerStale then "stale" else "known"
  let reject := fun code => (s, s.observe code)
  if s.poisoned || s.locked then return reject quiet
  let some peer := input.peer | return reject quiet
  let some c := s.candidates.find? (fun c => c.nonce == input.nonce) | return reject "new"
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

def State.remember (s : State) (input : Command) (refresh admitted duress : Bool)
    (code : String) (delay : Nat := 0) : State × Reply :=
  let fireAt := s.wall + if refresh then 0 else s.config.hold
  let firstSeen := min s.wall input.seen
  let c : Candidate := {
    id := input.id, escape := input.escape, coins := input.coins,
    escapeCoins := input.escapeCoins, nonce := input.nonce
    signature := input.signature, carrier := input.carrier, expiry := input.expiry
    firstSeen, fireAt, holdAt := input.elapsed + 1000 * s.config.hold
    duress, holders := [s.config.selfId], opened := refresh, refresh, admitted }
  let charges := if refresh || !admitted then s.charges
    else { txid := input.id.toUTF8.data.toList, amount := input.hotCharge,
           recordedAt := s.wall, exposed := false } :: s.charges
  let cutoff := s.cutoff.map fun limit =>
    if admitted && !refresh then max s.wall (min limit (fireAt - s.config.epsilon)) else limit
  let next := { s with
    candidates := c :: s.candidates
    charges := charges
    cutoff := cutoff
    locked := s.locked || cutoff.any (· ≤ s.wall) }
  let next := (input.peer.map (next.noteHolder c)).getD next
  let reply := next.observe code c.firstSeen (c.fireAt - c.firstSeen) (delay := delay)
  (next, { reply with relay := true })

def State.ingressGate (s : State) (input : Command) : String :=
  if s.locked || s.poisoned then "lockdown"
  else if input.nonce.isEmpty then "nonce"
  else if input.expiry ≤ s.wall || input.now + s.config.maxAge < input.expiry then "expiry"
  else "ok"

def State.admit (s : State) (input : Command) : State × Reply := Id.run do
  let reject := fun code => (s, s.observe code)
  let gate := s.ingressGate input
  if gate != "ok" then return reject gate
  if s.candidates.any (fun c => c.nonce == input.nonce) then
    if input.peer.isSome then return s.receipt input
    return reject "replay"
  let refresh := input.escape.isEmpty
  if !refresh && input.expiry < s.wall + s.config.deliveryHorizon then return reject "horizon"
  if s.candidates.length ≥ 1024 then return reject "capacity"
  let (s, verdict, delay) := if refresh then (s, "ok", 0) else s.chargePin input
  let reject := fun code => if refresh then (s, s.observe code)
    else s.remember input false false (input.pin == 2) code delay
  if verdict != "ok" then return reject verdict
  if !input.present then return reject "preflight"
  if !refresh && input.expiry < s.wall + s.config.hold + s.config.slack then return reject "schedule"
  if refresh then
    if s.refreshBlocked || s.cutoff.isSome then return reject "subordinated"
    if input.age < s.config.refreshAge then return reject "refresh_age"
    if s.config.refreshRate * input.size < input.fee then return reject "refresh_fee"
  else
    if s.config.hotMaxTx < input.hotCharge then return reject "hot_tx"
    if s.config.hotMaxWindow < activeHotSpend s.config.hotWindow s.wall s.charges + input.hotCharge then
      return reject "hot_window"
    if input.escapeAmount * 100 < input.vaultAmount * s.config.coverage then return reject "coverage"
  if s.candidates.any (fun c => c.admitted && (c.id == input.id || c.escape == input.id ||
      (!input.escape.isEmpty && (c.id == input.escape || c.escape == input.escape)))) then
    return reject "identity"
  return s.remember input refresh true (input.pin == 2) "accepted"

def State.deadline (s : State) (c : Candidate) (escape : Bool) : Nat :=
  if escape then s.cutoff.getD 0 + s.config.slack else c.close s.config

def State.eligible (s : State) (c : Candidate) (escape : Bool) (elapsed : Nat) : Bool :=
  c.admitted && c.opened && !c.settled && !s.poisoned && s.wall ≤ s.deadline c escape &&
    if escape then s.locked && c.duress && s.cutoff.isSome
    else !s.locked && s.cutoff.isNone && c.fireAt ≤ s.wall &&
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
  | "ingress" => (s, s.observe (s.ingressGate input))
  | "admit" => s.admit input
  | "receipt" => s.receipt input
  | "release" => s.release input
  | "channel" => s.channel input
  | "settle" =>
    let next := { s with candidates := s.candidates.map fun c =>
      if c.id == input.id || c.escape == input.id then { c with settled := true } else c }
    (next, next.observe "ok")
  | "latch" =>
    let next := { s with locked := true }
    (next, next.observe "lockdown")
  | "poison" =>
    let next := { s with poisoned := true }
    (next, next.observe "lockdown")
  | "tick" => (s, s.observe "ok")
  | _ => (prior, prior.observe "malformed")

end PolicyCore.Revision5
