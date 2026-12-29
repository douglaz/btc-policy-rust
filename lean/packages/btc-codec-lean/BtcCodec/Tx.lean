import BtcCodec.Bytes

namespace BtcCodec

structure OutPoint where
  txid : Bytes
  vout : Nat
  deriving Repr, DecidableEq, BEq

structure TxIn where
  prevOut : OutPoint
  scriptSig : Bytes
  sequence : Nat
  deriving Repr, DecidableEq, BEq

structure TxOut where
  amount : Nat
  scriptPubKey : Bytes
  deriving Repr, DecidableEq, BEq

abbrev Witness := List Bytes

structure Tx where
  version : Nat
  inputs : List TxIn
  outputs : List TxOut
  witnesses : List Witness
  lockTime : Nat
  deriving Repr, DecidableEq, BEq

def OutPoint.WellFormed (p : OutPoint) := p.txid.length = 32 ∧ p.vout < 2^32
def TxIn.WellFormed (i : TxIn) :=
  i.prevOut.WellFormed ∧ i.scriptSig.length < 2^64 ∧ i.sequence < 2^32
def TxOut.WellFormed (o : TxOut) := o.amount < 2^64 ∧ o.scriptPubKey.length < 2^64
def witnessValid (w : Witness) := w.length < 2^64 ∧ ∀ x ∈ w, x.length < 2^64

structure Tx.WellFormed (t : Tx) : Prop where
  version : t.version < 2^32
  lockTime : t.lockTime < 2^32
  inputCount : t.inputs.length < 2^64
  outputCount : t.outputs.length < 2^64
  inputs : ∀ i ∈ t.inputs, i.WellFormed
  outputs : ∀ o ∈ t.outputs, o.WellFormed
  witnesses : ∀ w ∈ t.witnesses, witnessValid w
  framing : t.witnesses ≠ [] → t.inputs ≠ [] ∧ t.witnesses.length = t.inputs.length ∧
    t.witnesses.any (fun w => !w.isEmpty) = true

def encodeOutPoint (p : OutPoint) := p.txid ++ encodeLE 4 p.vout
def encodeInput (i : TxIn) :=
  encodeOutPoint i.prevOut ++ encodeVarBytes i.scriptSig ++ encodeLE 4 i.sequence
def encodeOutput (o : TxOut) := encodeLE 8 o.amount ++ encodeVarBytes o.scriptPubKey
def counted (f : α → Bytes) (xs : List α) := encodeCompactSize xs.length ++ xs.flatMap f
def encodeWitness (w : Witness) := counted encodeVarBytes w

def parseOutPoint : Parser OutPoint := fun bs => do
  let (id, bs) ← parseBytes 32 bs
  let (v, bs) ← parseLE 4 bs
  return (⟨id, v⟩, bs)

def parseInput : Parser TxIn := fun bs => do
  let (p, bs) ← parseOutPoint bs
  let (s, bs) ← parseVarBytes bs
  let (n, bs) ← parseLE 4 bs
  return (⟨p, s, n⟩, bs)

def parseOutput : Parser TxOut := fun bs => do
  let (a, bs) ← parseLE 8 bs
  let (s, bs) ← parseVarBytes bs
  return (⟨a, s⟩, bs)

theorem parseOutPoint_encode {p : OutPoint} (h : p.WellFormed) (r : Bytes) :
    parseOutPoint (encodeOutPoint p ++ r) = some (p, r) := by
  rw [parseOutPoint, encodeOutPoint, List.append_assoc, parseBytes_append h.1]
  simp only [Option.bind_eq_bind, Option.bind_some, parseLE_encodeLE (w := 4) h.2]
  rfl

theorem parseInput_encode {i : TxIn} (h : i.WellFormed) (r : Bytes) :
    parseInput (encodeInput i ++ r) = some (i, r) := by
  simp only [parseInput, encodeInput, List.append_assoc, parseOutPoint_encode h.1,
    Option.bind_eq_bind, Option.bind_some, parseVarBytes_encodeVarBytes h.2.1,
    parseLE_encodeLE (w := 4) h.2.2]
  rfl

theorem parseOutput_encode {o : TxOut} (h : o.WellFormed) (r : Bytes) :
    parseOutput (encodeOutput o ++ r) = some (o, r) := by
  simp only [parseOutput, encodeOutput, List.append_assoc, parseLE_encodeLE (w := 8) h.1,
    Option.bind_eq_bind, Option.bind_some, parseVarBytes_encodeVarBytes h.2]
  rfl

/-- Tail recursion stops at the first missing element even for a maximal wire count. -/
def parseMany (p : Parser α) : Nat → List α → Parser (List α)
  | 0, acc, bs => some (acc.reverse, bs)
  | n+1, acc, bs =>
    match p bs with
    | none => none
    | some (x, rest) => parseMany p n (x :: acc) rest

def parseCounted (p : Parser α) : Parser (List α) := fun bs => do
  let (n, bs) ← parseCompactSize bs
  parseMany p n [] bs

def parseWitness := parseCounted parseVarBytes

theorem parseMany_encode {xs : List α} {p : Parser α} {f : α → Bytes}
    (h : ∀ x ∈ xs, ∀ r, p (f x ++ r) = some (x, r)) (acc : List α) (r : Bytes) :
    parseMany p xs.length acc (xs.flatMap f ++ r) = some (acc.reverse ++ xs, r) := by
  induction xs generalizing acc with
  | nil => simp [parseMany]
  | cons x xs ih =>
    rw [List.length_cons, List.flatMap_cons, List.append_assoc, parseMany,
      h x (by simp)]
    simpa using ih (fun y hy => h y (by simp [hy])) (x :: acc)

theorem parseCounted_encode {xs : List α} {p : Parser α} {f : α → Bytes}
    (hn : xs.length < 2^64) (h : ∀ x ∈ xs, ∀ r, p (f x ++ r) = some (x, r)) (r : Bytes) :
    parseCounted p (counted f xs ++ r) = some (xs, r) := by
  rw [parseCounted, counted, List.append_assoc, parseCompactSize_encodeCompactSize hn]
  exact parseMany_encode h [] r

theorem parseWitness_encode {w : Witness} (h : witnessValid w) (r : Bytes) :
    parseWitness (encodeWitness w ++ r) = some (w, r) :=
  parseCounted_encode h.1 (fun x hx => parseVarBytes_encodeVarBytes (h.2 x hx)) r

private def body (t : Tx) (ws : List Witness) :=
  t.inputs.flatMap encodeInput ++ counted encodeOutput t.outputs ++
    ws.flatMap encodeWitness ++ encodeLE 4 t.lockTime

def serializeLegacy (t : Tx) :=
  encodeLE 4 t.version ++ encodeCompactSize t.inputs.length ++ body t []

def serializeSegwit (t : Tx) :=
  if t.witnesses.isEmpty then serializeLegacy t
  else encodeLE 4 t.version ++ [0, 1] ++ encodeCompactSize t.inputs.length ++ body t t.witnesses

private def parseBody (v n : Nat) (wit : Bool) (bs : Bytes) : Option Tx := do
  let (ins, bs) ← parseMany parseInput n [] bs
  let (outs, bs) ← parseCounted parseOutput bs
  let (ws, bs) ← if wit then parseMany parseWitness n [] bs else some ([], bs)
  if wit && !(ws.any fun w => !w.isEmpty) then none else
    let (lock, rest) ← parseLE 4 bs
    if rest.isEmpty then some ⟨v, ins, outs, ws, lock⟩ else none

def parseTx (bs : Bytes) : Option Tx := do
  let (v, bs) ← parseLE 4 bs
  let (n, bs) ← parseCompactSize bs
  if n = 0 then
    let (flag, bs) ← parseLE 1 bs
    if flag ≠ 1 then none else
      let (count, bs) ← parseCompactSize bs
      if count = 0 then none else parseBody v count true bs
  else parseBody v n false bs

private theorem parseBody_encode {t : Tx} (h : t.WellFormed) (wit : Bool)
    (hw : wit = true → t.witnesses ≠ []) :
    parseBody t.version t.inputs.length wit (body t (if wit then t.witnesses else [])) =
      some { t with witnesses := if wit then t.witnesses else [] } := by
  have hi := parseMany_encode (xs := t.inputs)
    (fun x hx => parseInput_encode (h.inputs x hx)) []
  have ho := parseCounted_encode h.outputCount
    (fun x hx => parseOutput_encode (h.outputs x hx))
  have hl := parseLE_encodeLE (w := 4) h.lockTime []
  rw [List.append_nil] at hl
  simp only [parseBody, body, List.append_assoc, hi, ho, Option.bind_eq_bind,
    Option.bind_some, List.reverse_nil, List.nil_append]
  cases wit with
  | false => simp [hl]
  | true =>
    obtain ⟨_, len, anyW⟩ := h.framing (hw rfl)
    have hwit := parseMany_encode (xs := t.witnesses)
      (fun w hw => parseWitness_encode (h.witnesses w hw)) []
    rw [len] at hwit
    simp [hwit, hl]
    simpa using anyW

private def stripped (bs : Bytes) : Option Tx := do
  let (v, bs) ← parseLE 4 bs
  let (n, bs) ← parseCompactSize bs
  parseBody v n false bs

private theorem decodeLegacy {t : Tx} (h : t.WellFormed) :
    stripped (serializeLegacy t) = some { t with witnesses := [] } := by
  simp only [stripped, serializeLegacy, List.append_assoc, parseLE_encodeLE (w := 4) h.version,
    Option.bind_eq_bind, Option.bind_some, parseCompactSize_encodeCompactSize h.inputCount]
  exact parseBody_encode h false (by simp)

theorem parseTx_serializeLegacy {t : Tx} (h : t.WellFormed) (hw : t.witnesses = [])
    (hn : t.inputs ≠ []) : parseTx (serializeLegacy t) = some t := by
  have nz : t.inputs.length ≠ 0 := by simp [hn]
  simp only [parseTx, serializeLegacy, List.append_assoc, parseLE_encodeLE (w := 4) h.version,
    Option.bind_eq_bind, Option.bind_some, parseCompactSize_encodeCompactSize h.inputCount,
    ite_eq_right nz]
  simpa [← hw] using parseBody_encode h false (by simp)

theorem parseTx_serializeSegwit {t : Tx} (h : t.WellFormed)
    (hw : t.witnesses.any (fun w => !w.isEmpty) = true) :
    parseTx (serializeSegwit t) = some t := by
  have ne : t.witnesses ≠ [] := by intro e; simp [e] at hw
  have nz : t.inputs.length ≠ 0 := by simp [(h.framing ne).1]
  have nw : t.witnesses.isEmpty ≠ true := by simp [ne]
  rw [parseTx, serializeSegwit, ite_eq_right nw, List.append_assoc, List.append_assoc,
    parseLE_encodeLE (w := 4) h.version]
  change (do
    let (count, bs) ← parseCompactSize (encodeCompactSize t.inputs.length ++ body t t.witnesses)
    if count = 0 then none else parseBody t.version count true bs) = some t
  rw [parseCompactSize_encodeCompactSize h.inputCount]
  simp only [Option.bind_eq_bind, Option.bind_some, ite_eq_right nz]
  exact parseBody_encode h true (fun _ => ne)

theorem serializeLegacy_injective {a b : Tx} (ha : a.WellFormed) (hb : b.WellFormed)
    (hw : a.witnesses = b.witnesses) (e : serializeLegacy a = serializeLegacy b) : a = b := by
  have eq := congrArg stripped e
  rw [decodeLegacy ha, decodeLegacy hb] at eq
  cases a; cases b; simp_all

theorem serializeSegwit_injective {a b : Tx} (ha : a.WellFormed) (hb : b.WellFormed)
    (na : a.inputs ≠ []) (nb : b.inputs ≠ [])
    (e : serializeSegwit a = serializeSegwit b) : a = b := by
  have rt : ∀ t : Tx, t.WellFormed → t.inputs ≠ [] → parseTx (serializeSegwit t) = some t := by
    intro t h hn
    by_cases hw : t.witnesses = []
    · simpa [serializeSegwit, hw] using parseTx_serializeLegacy h hw hn
    exact parseTx_serializeSegwit h (h.framing hw).2.2
  exact Option.some.inj ((rt a ha na).symm.trans ((congrArg parseTx e).trans (rt b hb nb)))

def CollisionFree (hash : Bytes → Bytes) := ∀ {x y}, hash x = hash y → x = y

theorem txid_preimage_injective {hash : Bytes → Bytes} (hc : CollisionFree hash)
    {a b : Tx} (ha : a.WellFormed) (hb : b.WellFormed)
    (e : hash (serializeLegacy a) = hash (serializeLegacy b)) :
    a.version = b.version ∧ a.inputs = b.inputs ∧ a.outputs = b.outputs ∧
    a.lockTime = b.lockTime := by
  have eq := congrArg stripped (hc e)
  rw [decodeLegacy ha, decodeLegacy hb] at eq
  simpa using eq

end BtcCodec
