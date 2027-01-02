import Lean.Data.Json.FromToJson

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

/-- The authorized transaction in this node's mempool that already spends every input of a
Refresh. -/
structure Resident where
  refresh : Bool
  coins : List String
  fee : Nat
  deriving FromJson

/-- Retained history, which lives as long as the process (`STO-7`). -/
structure History where
  /-- Escape accounting records, and the inputs that they name. -/
  records : Nat := 0
  refs : Nat := 0
  /-- Transactions, and the inputs that lead to their ancestors. -/
  entries : Nat := 0
  edges : Nat := 0
  bytes : Nat := 0
  deriving FromJson, DecidableEq

def History.add (a b : History) : History :=
  ⟨a.records + b.records, a.refs + b.refs, a.entries + b.entries, a.edges + b.edges, a.bytes + b.bytes⟩

/-- The fixed ceilings of `STO-7`. -/
def History.within (h : History) : Bool :=
  h.records ≤ 4096 && h.refs ≤ 262144 && h.entries ≤ 65536 && h.edges ≤ 262144 && h.bytes ≤ 134217728

/-- The greatest public level reached by any one committed counter (`API-19`). -/
def History.used (h : History) : Nat :=
  let reaches := fun level =>
    4096 * level ≤ h.records * 100 || 262144 * level ≤ h.refs * 100 ||
    65536 * level ≤ h.entries * 100 || 262144 * level ≤ h.edges * 100 ||
    134217728 * level ≤ h.bytes * 100
  if reaches 95 then 95 else if reaches 80 then 80 else if reaches 50 then 50 else 0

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
  /-- The outbound queue has no room for the relay of this request to every peer (`STO-16`). -/
  crowded : Bool := false
  malformed : Bool
  /-- The admission reading of the subordination rule, which also refuses. -/
  subordinated : Bool
  /-- The first violation checked before the Hot cap, and the first checked after it. -/
  early : Option Violation
  late : Option Violation
  escapeViolation : Option Violation
  /-- What a release would replace. Without it, every input is unspent. -/
  resident : Option Resident := none
  /-- What the history of this request takes, and what its exact replay key takes while it is live. -/
  history : History := {}
  keyBytes : Nat := 0
  deriving FromJson

/-- The gate that ended one admitted request. -/
inductive Gate where
  | accepted | repeated
  | oversize | outbox | horizon | lateExpiry | lateHorizon | pinBudget | pin | malformed | history | preflight
  | violation (reason : Violation) | velocity | ledgerFull | escapeViolation (reason : Violation) | coverage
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
  | .outbox => "outbox"
  | .horizon | .lateHorizon => "horizon"
  | .lateExpiry => "expiry"
  | .pinBudget => "pin_budget"
  | .pin => "pin"
  | .malformed => "undecodable"
  | .history => "history"
  | .preflight => "preflight"
  | .violation reason => reason.code
  | .velocity => "hot_window"
  | .ledgerFull => "hot_ledger"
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
  | .accepted | .repeated | .lateExpiry | .lateHorizon | .pinBudget | .pin | .history | .preflight
  | .violation .hotBudget | .velocity | .ledgerFull | .schedule | .identity | .capacity => true
  | _ => false

/-- Gates 13, 14, 16 and 17: `SPN-5` has them refuse a Spend before gate 19 looks up its
commitments. -/
def Gate.precedesLookup : Gate → Bool
  | .lateExpiry | .lateHorizon | .pinBudget | .pin | .malformed => true
  | _ => false

/-- Whether every user signature of the principal had verified when this gate ended the request.
`STO-7` keeps the history charge from there on, whatever the outcome. -/
def Gate.verified : Gate → Bool
  | .violation .sighash | .violation .userSignature => false
  | .violation _ | .escapeViolation _ | .accepted | .repeated | .velocity | .ledgerFull | .coverage
  | .schedule | .identity | .capacity | .refreshAge | .refreshRate => true
  | _ => false

/-- Node-local outcomes are relayed. A policy refusal is not, except an over-cap Spend (`SPN-19`).
A Refresh relays only its acceptance, its subordination and a full history (`SPN-43`). -/
def Gate.propagates (gate : Gate) (refresh : Bool) : Bool :=
  if refresh then match gate with
    | .accepted | .repeated | .subordinated | .history => true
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
  /-- This Carrier came with the Duress PIN. -/
  own : Bool
  /-- The Escape's own bit: a decision that selected it had the pair's Duress bit. -/
  duress : Bool
  holders : List Nat
  opened : Bool
  /-- The time that the latest holder decision that opened or selected this row started from, or one
  after the cutoff, which moves the window of every selected Escape (`DUR-20`). -/
  decidedAt : Nat := 0
  /-- The window of this pair's Escape has closed on an armed node. No later `T` opens it again
  (`SPN-41`). -/
  closed : Bool := false
  /-- `D`, in milliseconds of the monotonic clock. No peer's receipt counts from then on (`DUR-6`). -/
  endsAt : Nat := 0
  refresh : Bool
  admitted : Bool
  settled : Bool := false
  /-- This node sent the Hot spend or the Refresh itself. -/
  broadcast : Bool := false
  /-- The Carrier carries an acceptance, so its holder quorum opens the resident pair. -/
  accepts : Bool := false

/-- One `Accepted` answer, retained until its commitment expires (`SPN-23`). -/
structure Acceptance where
  key : String
  id : String
  escape : String
  firstSeen : Nat
  remaining : Nat
  expiry : Nat
  /-- What the exact key takes in the replay index. -/
  bytes : Nat := 0

/-- One accepted Hot commitment in the spending window (`POL-16`). -/
structure Charge where
  id : String
  amount : Nat
  /-- Milliseconds of the monotonic clock. -/
  reservedAt : Nat
  expiry : Nat
  /-- This guardian has authorized its partial, or the hand-off to its backend. -/
  exposed : Bool := false
  deriving DecidableEq

/-- What the arm hook writes for one Spend, under every PIN alike (`DUR-4`). It stays with the nonce
when its request has ended (`NCH-40`), and gives no holder and no other authority. -/
structure Intent where
  /-- The pair that the request names, or two empty ids, which group with nothing. -/
  id : String := ""
  escape : String := ""
  /-- This request came with the Duress PIN. -/
  duress : Bool := false
  firstSeen : Nat := 0
  /-- The in-flight marker (`SPN-31`): the request has passed gate 14, and its evaluation runs. Only
  its `admit` or its `abandon` ends that, whatever the clocks do meanwhile. -/
  ruling : Bool := false
  deriving DecidableEq

/-- One coordinator nonce consumed here (`SPN-11`). -/
structure Consumed where
  nonce : String
  expiry : Nat
  /-- `D`, in milliseconds of the monotonic clock. A Refresh has none. -/
  endsAt : Nat
  intent : Intent := {}

structure State where
  config : Config
  /-- The effective time of this step. A backward step of the clock lowers it to `highWater`. -/
  wall : Nat := 0
  /-- The greatest expiry of a nonce that an accept has pruned (`SPN-13`). -/
  highWater : Nat := 0
  /-- The greatest effective time read at a holder decision or a Hot acceptance (`DUR-7`). -/
  ratchet : Nat := 0
  /-- The freshness clock of the node channel, which only its own envelopes move (`NCH-13`). -/
  channelWater : Nat := 0
  /-- `T`. Every holder decision writes it under both PINs, and only `armed` makes it a cutoff. -/
  deadline : Nat := 0
  armed : Bool := false
  locked : Bool := false
  poisoned : Bool := false
  candidates : List Candidate := []
  consumed : List Consumed := []
  acceptances : List Acceptance := []
  /-- The committed charges. Nothing refunds them (`STO-7`). -/
  history : History := {}
  charges : List Charge := []
  channelNonces : List (Nat × String × Nat) := []
  channelAttempts : List (Nat × Nat) := []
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

/-- A holder decision has opened this pair or selected its Escape, under either PIN. -/
def Candidate.decided (c : Candidate) : Bool :=
  !c.refresh && (c.opened || 0 < c.decidedAt)

def State.pending (s : State) : List String :=
  (s.candidates.filter fun c => c.admitted && !c.refresh && !c.settled && s.wall ≤ c.expiry).map (·.id)

/-- `SPN-45`: a Refresh waits for every pending spend, for every spend whose in-flight marker is held
(`SPN-31`), and until any cutoff a duress twin could have. It reads neither the arm nor a PIN
result. -/
def State.refreshBlocked (s : State) : Bool :=
  !s.pending.isEmpty || s.consumed.any (·.intent.ruling) || s.wall < s.deadline || s.candidates.any (fun c =>
    !c.refresh && c.opened && s.wall < c.firstSeen + s.config.duressDelay)

def State.observe (s : State) (code : String) (seen remaining deadline delay : Nat := 0) : Reply :=
  ⟨code, seen, remaining, deadline, s.locked, s.pending, delay, false⟩

/-- The latest time that `T`, the close of a Hot window and the start of a holder decision read. -/
def State.latest (s : State) : Nat := max s.ratchet s.wall

/-- Whether the registry holds a row at this effective time (`SPN-41`). -/
def State.keeps (s : State) (now : Nat) (c : Candidate) : Bool :=
  -- An opened row stays until the last window that its own decision can have given an Escape
  -- (`DUR-20`). Later decisions move `T` on an unarmed node, so it does not count here. The arm
  -- ends the row at the close of `T` and the slack, before which both PINs keep the same. `SPN-41`
  -- removes every selected Escape with its pair there, whatever its expiry. Here `c.expiry` still
  -- holds such a row, whose window has closed (`DUR-20`), and it can answer for its commitment.
  now ≤ c.expiry || (!c.refresh && c.opened &&
    now ≤ c.decidedAt + s.config.duressDelay + s.config.slack &&
    !(s.deadline + s.config.slack < now && s.armed))

/-- `POL-18`: a charge that this guardian never exposed is refunded once the clock itself has passed
its expiry and its spend has left the registry. -/
def Charge.refundable (r : Charge) (raw : Nat) (rows : List Candidate) : Bool :=
  !r.exposed && r.expiry < raw && !rows.any (fun c => c.admitted && c.id == r.id)

/-- Mark the charge of this spend. No refund reaches it from now on. -/
def State.expose (s : State) (id : String) : State :=
  { s with charges := s.charges.map fun r => if r.id == id then { r with exposed := true } else r }

def State.advance (s : State) (raw : Nat) : State :=
  let now := max s.highWater raw
  -- A row that the registry drops stays as the record of its commitment and of its Duress bit
  -- while a corrected clock can still bring that commitment back (`SPN-32`, `NCH-40`).
  let candidates := (s.candidates.filter fun c => s.keeps now c || s.highWater < c.expiry).map fun c =>
    let closed := c.closed || (s.deadline + s.config.slack < now && s.armed && c.decided)
    if s.keeps now c then { c with closed } else { c with closed, admitted := false }
  { s with
    wall := now
    locked := s.locked || (s.armed && s.deadline ≤ { s with wall := now }.latest)
    candidates
    charges := s.charges.filter (!·.refundable raw candidates)
    acceptances := s.acceptances.filter (fun row => now ≤ row.expiry) }

/-- `a` or `b`, computed from both and without a branch on either. -/
def either (a b : Bool) : Bool := (a.toUInt8 ||| b.toUInt8) != 0

/-- `yes` if `bit` is set and `no` if not, computed from both and without a branch on the bit. -/
def pick (bit : Bool) (yes no : Nat) : Nat :=
  bit.toUInt8.toNat * yes + (1 - bit.toUInt8.toNat) * no

/-- Two Carriers of one Spend commitment share their duress bit (`DUR-5`). The intent of a request
that is still being ruled on counts from gate 12 on, and so does the one of a request that ended.
Every record is visited under both PINs, and what is compared is public: the ids, not the bits. -/
def State.pairDuress (s : State) (c : Candidate) : Bool :=
  let bit := s.candidates.foldl (fun bit row =>
    let same := !row.refresh && !c.id.isEmpty && row.id == c.id
    bit ||| (row.duress.toUInt8 &&& same.toUInt8)) c.duress.toUInt8
  let bit := s.consumed.foldl (fun bit row =>
    let same := !c.id.isEmpty && row.intent.id == c.id
    bit ||| (row.intent.duress.toUInt8 &&& same.toUInt8)) bit
  bit != 0

/-- The start of a holder decision, lowered to the first sight of a record of the same Spend. The
record's bit masks only what it contributes: with a clear one, `start` is compared with itself. -/
def lowered (start : Nat) (bit same : Bool) (firstSeen : Nat) : Nat :=
  if same then
    let seen := pick bit firstSeen start
    pick (start ≤ seen) start seen
  else start

/-- `T` as a holder decision computes it (`DUR-13`). It starts at the latest time read, or at the
first sight of the earliest Duress record of the same Spend. A Hot spend caps it while its window is
open, unless this node sent that spend. -/
def State.computeDeadline (s : State) (c : Candidate) : Nat :=
  let start := s.candidates.foldl (fun start row =>
    lowered start row.own (row.nonce == c.nonce || (!c.id.isEmpty && row.id == c.id)) row.firstSeen)
    s.latest
  let start := s.consumed.foldl (fun start row =>
    lowered start row.intent.duress
      (row.nonce == c.nonce || (!c.id.isEmpty && row.intent.id == c.id)) row.intent.firstSeen) start
  max s.wall (s.candidates.foldl (fun limit row =>
    if row.admitted && !row.refresh && !row.broadcast && s.latest ≤ row.close s.config
    then min limit (row.fireAt - s.config.epsilon) else limit) (start + s.config.duressDelay))

def State.noteHolder (s : State) (c : Candidate) (peer : Nat) : State :=
  if c.opened || c.holders.contains peer || c.expiry ≤ s.wall then s
  else
    let holders := peer :: c.holders
    let opened := s.config.threshold ≤ holders.length
    let duress := s.pairDuress c
    let computed := s.computeDeadline c
    let deadline := if !opened then s.deadline
      else pick s.armed (max s.wall (min s.deadline computed)) computed
    let armed := if opened then either s.armed duress else s.armed
    -- After the cutoff this decision writes a later `T`, and with it the window of every selected
    -- Escape (`DUR-20`). No node gets here without Lockdown.
    let moved := opened && s.deadline < s.wall && s.armed
    let candidates := s.candidates.map fun row =>
      if row.nonce == c.nonce then
        { row with
          holders, opened
          duress := if opened then duress else row.duress
          decidedAt := if opened then s.latest else row.decidedAt }
      else if opened && row.admitted && !row.refresh && !c.escape.isEmpty && row.escape == c.escape then
        -- Selection is by Escape id. Only an accepted Carrier of this pair opens it.
        { row with
          opened := row.opened || (c.accepts && !c.id.isEmpty && row.id == c.id)
          duress := either row.duress duress
          decidedAt := s.latest }
      else if moved && row.decided then { row with decidedAt := s.latest }
      else row
    { s with
      deadline
      armed
      ratchet := if opened then s.latest else s.ratchet
      locked := s.locked || (armed && deadline ≤ s.latest)
      candidates }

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
  s.consumed.any (fun row => row.nonce == nonce)

/-- `SPN-11`: a nonce is live until its expiry and its `D` have both passed, and as long as its own
evaluation runs (`SPN-31`). -/
def Consumed.live (row : Consumed) (now elapsed : Nat) : Bool :=
  row.intent.ruling || now < row.expiry || elapsed < row.endsAt

/-- Accept this nonce. Only an accept prunes, and the high-water keeps a pruned nonce expired
whatever the clock does later (`SPN-13`, `SPN-14`). -/
def State.consume (s : State) (input : Command) (endsAt : Nat) (intent : Intent := {}) : State :=
  let live := fun (row : Consumed) => row.live s.wall input.elapsed
  { s with
    highWater := (s.consumed.filter (!live ·)).foldl (fun water row => max water row.expiry) s.highWater
    consumed := ⟨input.nonce, input.expiry, endsAt, intent⟩ :: s.consumed.filter live }

/-- The intent of a Spend that waits for its ruling. -/
def State.ruling (s : State) (nonce : String) : Option Consumed :=
  s.consumed.find? (fun row => row.nonce == nonce && row.intent.ruling)

/-- The ruling on this nonce has ended. An intent that names no pair yet takes the ids that the
evaluation has computed (`DUR-4`). -/
def State.finish (s : State) (nonce id escape : String) : State :=
  { s with consumed := s.consumed.map fun row =>
      if row.nonce == nonce && row.intent.ruling then
        { row with intent := { row.intent with
            ruling := false
            id := if row.intent.id.isEmpty then id else row.intent.id
            escape := if row.intent.id.isEmpty then escape else row.intent.escape } }
      else row }

/-- Count a peer as a holder of a Carrier that this node has staged (`NCH-29`). Lockdown ends no
decision that is still due (`SPN-23`): it can complete the quorum of an Escape and releases nothing
Hot. A poisoned node decides nothing, and the exception for an old envelope ends with Lockdown
(`NCH-37`). `decided` says that this receipt brought the decision, under both PINs alike. -/
def State.receipt (s : State) (input : Command) : State × Reply := Id.run do
  let quiet := if input.outerStale then "stale" else "known"
  let reject := fun code => (s, s.observe code)
  if s.poisoned || (s.locked && input.outerStale) then return reject quiet
  let some peer := input.peer | return reject quiet
  let some c := s.candidates.find? (fun c => c.nonce == input.nonce)
    | return reject (if s.knows input.nonce then quiet else "new")
  if c.refresh || c.opened || c.holders.contains peer || input.expiry != c.expiry ||
      c.endsAt ≤ input.elapsed then return reject quiet
  if c.expiry ≤ s.wall then return reject "retry"
  let alternate := (c.alternateClaims.find? (fun pair => pair.1 == peer)).map Prod.snd
  if c.signature == input.signature || alternate == some input.claim then
    if input.outerStale then return reject "retry"
    let next := s.noteHolder c peer
    return (next, next.observe (if s.config.threshold ≤ c.holders.length + 1 then "decided" else "known"))
  if input.carrier.isEmpty then return reject (if alternate.isNone then "derive" else quiet)
  if c.carrier != input.carrier || alternate.isSome then return reject quiet
  let c := { c with alternateClaims := (peer, input.claim) :: c.alternateClaims }
  let next := { s with candidates := s.candidates.map (fun row => if row.nonce == c.nonce then c else row) }
  if input.outerStale then return (next, next.observe "retry")
  let next := next.noteHolder c peer
  return (next, next.observe (if s.config.threshold ≤ c.holders.length + 1 then "decided" else "known"))

/-- The retained answer for this request's exact pair. -/
def State.acceptance (s : State) (input : Command) : Option Acceptance :=
  s.acceptances.find? (fun row => row.id == input.id && row.escape == input.escape)

/-- Whether this node accepted exactly these bytes, in this commitment context, and retains that. -/
def State.retained (s : State) (input : Command) : Bool :=
  !input.key.isEmpty && s.acceptances.any (fun row => row.key == input.key)

/-- `POL-19`: a charge is live while the monotonic window or the commitment's expiry is. -/
def Charge.live (c : Charge) (window : Nat) (input : Command) : Bool :=
  input.elapsed ≤ c.reservedAt + 1000 * window || input.now ≤ c.expiry

def State.liveCharges (s : State) (input : Command) : List Charge :=
  s.charges.filter (·.live s.config.hotWindow input)

def hotTotal (charges : List Charge) : Nat := (charges.map (·.amount)).sum

/-- Only an accepted Hot spend releases the charges that are no longer live. -/
def State.charged (s : State) (input : Command) (gate : Gate) : List Charge :=
  if input.refresh || gate != .accepted then s.charges
  else { id := input.id, amount := input.hotCharge
         reservedAt := input.elapsed, expiry := input.expiry } :: s.liveCharges input

/-- The committed history with the bytes of the live replay keys, which their pruning returns. -/
def State.held (s : State) : History :=
  s.history.add { bytes := (s.acceptances.map (·.bytes)).sum }

/-- `SPN-23` gate 20a: whether the history of a fresh request fits. The ruling is one step, so
nothing else can take the reserved space before the ruling keeps it or gives it back. -/
def State.room (s : State) (input : Command) : Bool :=
  (s.held.add (input.history.add { bytes := input.keyBytes })).within

/-- Keep the charge of this request, if its gate keeps one. An exact replay reuses its earlier
charge. -/
def State.record (s : State) (input : Command) (gate : Gate) : State :=
  { s with history := if gate.verified && !s.retained input then s.history.add input.history else s.history }

/-- Settle what the deciding gate does with the request of a consumed nonce: whether it is relayed,
whether this node becomes a holder, and which answer it gets. -/
def State.remember (s : State) (input : Command) (gate : Gate) (row : Consumed)
    (delay : Nat := 0) : State × Reply :=
  let propagate := gate.propagates input.refresh
  let accepted := gate == .accepted
  let intent := row.intent
  let computed := fun id => if gate.precedesLookup then "" else id
  let s := (s.finish input.nonce (computed input.id) (computed input.escape)).record input gate
  if !accepted && (input.refresh || !gate.stages) then
    let first := s.acceptance input
    let reply := if gate == .repeated then
        s.observe gate.code ((first.map (·.firstSeen)).getD 0) ((first.map (·.remaining)).getD 0)
      else s.observe gate.code
    (s, { reply with relay := propagate })
  else
    let fireAt := s.wall + if input.refresh then 0 else s.config.hold
    let firstSeen := intent.firstSeen
    let answer := ((if gate == .repeated then s.acceptance input else none).getD
      { key := input.key, id := input.id, escape := input.escape, firstSeen
        remaining := fireAt - firstSeen, expiry := input.expiry })
    -- `SPN-23`: before the lookup of gate 19, only the arm hook's own names the pair.
    let c : Candidate := {
      id := if gate.precedesLookup then intent.id else input.id
      escape := if gate.precedesLookup then intent.escape else input.escape
      coins := input.coins,
      escapeCoins := input.escapeCoins, nonce := input.nonce
      signature := input.signature, carrier := input.carrier, expiry := input.expiry
      firstSeen, fireAt, holdAt := input.elapsed + 1000 * s.config.hold
      own := intent.duress, duress := intent.duress, holders := [s.config.selfId]
      opened := input.refresh, refresh := input.refresh, endsAt := row.endsAt
      admitted := accepted, accepts := accepted || gate == .repeated }
    -- `DUR-14`: a spend whose window has closed before it opens moves no `T`.
    let deadline := if s.armed && accepted && !input.refresh && s.latest ≤ c.close s.config
      then max s.wall (min s.deadline (fireAt - s.config.epsilon)) else s.deadline
    let next := { s with
      candidates := c :: s.candidates
      acceptances := if c.accepts && !s.acceptances.any (·.key == input.key)
        then { answer with key := input.key, bytes := input.keyBytes } :: s.acceptances else s.acceptances
      charges := s.charged input gate
      deadline
      ratchet := if c.accepts && !input.refresh then s.latest else s.ratchet
      locked := s.locked || (s.armed && deadline ≤ s.latest) }
    (next, { next.observe gate.code answer.firstSeen answer.remaining (delay := delay) with relay := propagate })

/-- The gates that leave the nonce unused. `seen` is this node's effective admission time. Only the
first look at a request reads the far end of the window here. Later steps have `lateGate` for it. -/
def State.ingressGate (s : State) (input : Command) (first : Bool := false) : String :=
  if s.locked || s.poisoned then "lockdown"
  else if input.nonce.isEmpty then "nonce"
  else if input.expiry ≤ min s.wall input.seen ||
      (first && input.now + s.config.maxAge < input.expiry) then "expiry"
  else
    let live := s.consumed.filter (·.live s.wall input.elapsed)
    if live.any (·.nonce == input.nonce) then "replay"
    else if 4096 ≤ live.length then "nonce_capacity"
    else "ok"

/-- Gates 9 and 10: they end the request before any PIN or backend work. -/
def State.entryGate (s : State) (input : Command) : Option Gate :=
  if input.oversize then some .oversize
  else if input.crowded then some .outbox
  else if !input.refresh && input.expiry < min s.wall input.seen + s.config.deliveryHorizon then some .horizon
  else none

def State.ingress (s : State) (input : Command) : State × Reply :=
  let input := { input with seen := s.wall }
  let gate := s.ingressGate input (first := true)
  let code := if gate != "ok" then gate
    else match s.entryGate input with
      | some gate => gate.code
      | none => if input.refresh && s.refreshBlocked then "subordinated" else "ok"
  (s, s.observe code (seen := s.wall))

/-- Gates 13 and 16: the three clock predicates, read again after slow work (`SPN-17`). The node has
recorded the intent of a Spend by now. -/
def State.lateGate (s : State) (input : Command) : Option Gate :=
  if input.expiry ≤ s.wall || input.now + s.config.maxAge < input.expiry then some .lateExpiry
  else if !input.refresh && input.expiry < s.wall + s.config.deliveryHorizon then some .lateHorizon
  else none

/-- The first policy violation of the principal transaction, in `SPN-26` order. -/
def Command.violation (input : Command) (cfg : Config) : Option Violation :=
  input.early.or ((if cfg.hotMaxTx < input.hotCharge then some .hotBudget else none).or input.late)

/-- The registered pair both commitments name, so changed PSBT bytes cannot charge it again. -/
def State.resident (s : State) (input : Command) : Bool :=
  s.candidates.any (fun c => c.admitted && !c.refresh && !c.settled && c.id == input.id && c.escape == input.escape)

/-- `SPN-32`: this guardian has accepted the Spend before, and its pair has left the registry. -/
def State.removed (s : State) (input : Command) : Bool :=
  !input.refresh && s.candidates.any (fun c => !c.refresh && c.accepts && c.id == input.id)

def State.taken (s : State) (input : Command) : Bool :=
  input.id == input.escape || s.removed input || s.candidates.any (fun c => c.admitted && (c.id == input.id || c.escape == input.id ||
    (!input.escape.isEmpty && (c.id == input.escape || c.escape == input.escape))))

def State.full (s : State) : Bool :=
  1024 ≤ s.candidates.countP (fun c => c.admitted && s.wall ≤ c.expiry)

/-- The last check of `SPN-27`: the Escape spends exactly the coins of the spend, in any order. -/
def Command.sameCoins (input : Command) : Bool := input.coins.isPerm input.escapeCoins

def State.ruleSpend (s : State) (input : Command) : Gate :=
  if input.malformed then .malformed
  else if s.retained input then .repeated
  else if !s.room input then .history
  else if !input.present then .preflight
  else match input.violation s.config with
    | some reason => .violation reason
    | none =>
      let live := s.liveCharges input
      if !s.resident input && s.config.hotMaxWindow < hotTotal live + input.hotCharge then .velocity
      else if !s.resident input && 4096 ≤ live.length then .ledgerFull
      else match input.escapeViolation with
        | some reason => .escapeViolation reason
        | none =>
          if input.escapeAmount * 100 < input.vaultAmount * s.config.coverage then .coverage
          else if !input.sameCoins then .escapeViolation .consistency
          else if s.resident input then .repeated
          else if input.expiry < s.wall + s.config.hold + s.config.slack then .schedule
          else if s.taken input then .identity
          else if s.full then .capacity
          else .accepted

def State.ruleRefresh (s : State) (input : Command) : Gate :=
  if input.malformed then .malformed
  else if input.subordinated || s.refreshBlocked then .subordinated
  else if s.retained input then .repeated
  else if !s.room input then .history
  else if !input.present then .preflight
  else match input.violation s.config with
    | some reason => .violation reason
    | none =>
      if input.age < s.config.refreshAge then .refreshAge
      else if s.config.refreshRate * input.size < input.fee then .refreshRate
      else if s.taken input then .identity
      else if s.full then .capacity
      else .accepted

/-- The pair of the acceptance that retains exactly these bytes, or two empty ids. -/
def State.retainedPair (s : State) (input : Command) : String × String :=
  if input.key.isEmpty then ("", "")
  else match s.acceptances.find? (fun row => row.key == input.key) with
    | some row => (row.id, row.escape)
    | none => ("", "")

/-- Gates 11 to 14 of a Spend, before anything asks the backend. The arm hook writes the intent with
the one exact lookup of `SPN-23`, which refuses nothing. Then the clocks are read again, and the PIN
is charged. `armed` says that the request waits for its ruling. -/
def State.arm (s : State) (input : Command) : State × Reply :=
  let gate := s.ingressGate input
  if gate != "ok" || input.refresh then (s, s.observe gate)
  else
    let endsAt := input.elapsed + 1000 * (input.expiry - s.wall)
    let firstSeen := min s.wall input.seen
    match s.entryGate input with
    | some gate => (s.consume input endsAt).remember input gate ⟨input.nonce, input.expiry, endsAt, {}⟩
    | none =>
      let (id, escape) := s.retainedPair input
      let intent : Intent := { id, escape, duress := input.pin == 2, firstSeen, ruling := true }
      let row : Consumed := ⟨input.nonce, input.expiry, endsAt, intent⟩
      let held := s.consume input endsAt intent
      match held.lateGate input with
      | some gate => held.remember input gate row
      | none => match held.chargePin input with
        | (charged, some gate, delay) => charged.remember input gate row delay
        | (charged, none, _) => (charged, charged.observe "armed" (seen := firstSeen))

/-- Rule on one request. A Refresh has only this step. A Spend has been through `arm`, whose intent
says what its PIN was and which pair it names: this step reads neither the PIN nor the budget. A
relaying peer is counted afterwards, by its `receipt`. -/
def State.admit (s : State) (input : Command) : State × Reply :=
  if input.refresh then
    let gate := s.ingressGate input
    if gate != "ok" then (s, s.observe gate)
    else
      let row : Consumed := ⟨input.nonce, input.expiry, 0, { firstSeen := min s.wall input.seen }⟩
      let held := s.consume input 0 row.intent
      held.remember input (((s.entryGate input).or (s.lateGate input)).getD (s.ruleRefresh input)) row
  else match s.ruling input.nonce with
    -- No request reaches this: nothing but this step or `abandon` ends the ruling that `arm` began.
    | none => (s, s.observe "expiry")
    | some row =>
      if s.locked || s.poisoned then
        let next := s.finish input.nonce "" ""
        (next, next.observe "lockdown")
      else s.remember input ((s.lateGate input).getD (s.ruleSpend input)) row

/-- `SPN-38`: the close of a Hot window is read at the ratchet too. Every other close and every
opening is read at effective time. -/
def State.closeRead (s : State) (c : Candidate) (escape : Bool) : Nat :=
  if escape || c.refresh then s.wall else s.latest

def State.closesAt (s : State) (c : Candidate) (escape : Bool) : Nat :=
  if escape then s.deadline + s.config.slack else c.close s.config

/-- A settled pair releases no Hot spend and no Refresh again. Its Escape stays due until the window
closes, so an eviction or a reorganization is answered with another send (`SPN-39`, `DUR-31`).
Lockdown does not show that this window is open: it latches at the ratchet, and it stays when the
clock is corrected to before `T` (`DUR-7`, `DUR-20`). -/
def State.eligible (s : State) (c : Candidate) (escape : Bool) (elapsed : Nat) : Bool :=
  c.admitted && c.opened && !s.poisoned && s.closeRead c escape ≤ s.closesAt c escape &&
    if escape then s.locked && c.duress && !c.closed && s.armed && s.deadline ≤ s.wall
    else !c.settled && !s.locked && !s.armed && c.fireAt ≤ s.wall &&
      (if c.refresh then !s.refreshBlocked else c.holdAt ≤ elapsed)

/-- `WTC-25` and `SPN-46`: only a Refresh replaces, and only a cheaper Refresh of exactly the same
coins in the same order. -/
def Candidate.replaces (c : Candidate) (fee : Nat) (old : Resident) : Bool :=
  c.refresh && old.refresh && old.coins == c.coins && old.fee < fee

/-- Whether this guardian may sign or send one commitment now. The answer binds to that commitment
alone. An earlier one for the same coin refuses nothing: the coin's present state does, as
`present` and `resident` report it. -/
def State.release (s : State) (input : Command) : State × Reply := Id.run do
  let reject := fun code => (s, s.observe code)
  let some c := s.candidates.find? (fun c => c.admitted && (c.id == input.id || c.escape == input.id))
    | return reject "unknown"
  let escape := c.escape == input.id
  if !s.eligible c escape input.elapsed || !input.present then
    -- The operator is told of `closed`, which must not depend on the arm, and not of `waiting`.
    return reject (if !escape && c.close s.config < s.closeRead c false then "closed" else "waiting")
  if escape && input.escapeAmount * 100 < input.vaultAmount * s.config.coverage then
    return reject "coverage"
  if escape && input.fee < input.size * s.config.escapeFloor then return reject "fee_floor"
  if !input.resident.all (c.replaces input.fee) then return reject "replacement"
  return (s, s.observe "release" (deadline := s.closesAt c escape))

/-- An Escape that the backend refuses for its fee alone, and whose fee is below the standalone
requirement at its exact size, may leave as an export to the provisioned operator (`DUR-37`). It does
so strictly after the concealment horizon and inside the Escape window (`DUR-38`). -/
def State.exportWindow (s : State) : Bool :=
  s.armed && s.deadline + s.config.deliveryHorizon < s.wall && s.wall ≤ s.deadline + s.config.slack

def State.exportParent (s : State) (input : Command) : State × Reply :=
  let released := (s.release input).2
  if released.code == "release" && s.exportWindow &&
      s.candidates.any (fun c => c.admitted && c.escape == input.id) then
    (s, { released with code := "export" })
  else (s, s.observe "waiting")

def State.channel (s : State) (input : Command) : State × Reply := Id.run do
  let some peer := input.peer | return (s, s.observe "unknown_sender")
  let now := max s.channelWater input.now
  let s := { s with
    channelWater := now
    channelNonces := s.channelNonces.filter (fun row => now ≤ row.2.2 + 300)
    channelAttempts := s.channelAttempts.filter (fun row => now < row.2 + 60) }
  if s.channelAttempts.countP (fun row => row.1 == peer) ≥ 600 then
    return (s, s.observe "channel_quota")
  let s := { s with channelAttempts := (peer, now) :: s.channelAttempts }
  if input.timestamp + 300 < now || now + 60 < input.timestamp then return (s, s.observe "stale")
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
  | "release" =>
    let result := s.release input
    (if result.2.code == "release" then result.1.expose input.id else result.1, result.2)
  | "export" => s.exportParent input
  | "channel" => s.channel input
  | "settle" | "sent" =>
    let next := { s with candidates := s.candidates.map fun c =>
      if c.id == input.id || c.escape == input.id then
        { c with settled := true, broadcast := c.broadcast || (input.kind == "sent" && c.id == input.id) }
      else c }
    (next, next.observe "ok")
  | "latch" =>
    let next := { s with locked := true }
    (next, next.observe "lockdown")
  | "poison" =>
    let next := { s with poisoned := true, locked := true }
    (next, next.observe "lockdown")
  | "tick" => (s, s.observe "ok")
  | "arm" => s.arm input
  -- The evaluation of this nonce ended without an `admit`, by a fault of its worker.
  | "abandon" =>
    let next := s.finish input.nonce "" ""
    (next, next.observe "ok")
  | _ => (prior, prior.observe "malformed")

end PolicyCore.Revision5
