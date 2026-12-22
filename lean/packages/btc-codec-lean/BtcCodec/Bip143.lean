import BtcCodec.Tx
import BtcCodec.Sha256

namespace BtcCodec

def sighashAll : Nat := 1
def sighashNone : Nat := 2
def sighashSingle : Nat := 3
def anyoneCanPay : Nat := 0x80

def baseType (flags : Nat) := flags &&& 0x1f
def hasAnyoneCanPay (flags : Nat) := flags &&& anyoneCanPay != 0

def prevoutBytes (t : Tx) := t.inputs.flatMap fun x => encodeOutPoint x.prevOut
def sequenceBytes (t : Tx) := t.inputs.flatMap fun x => encodeLE 4 x.sequence
def outputBytes (t : Tx) := t.outputs.flatMap encodeOutput
def zeroHash : Bytes := List.replicate 32 0

abbrev Hash := Bytes → Bytes

def hashPrevouts (hash : Hash) (t : Tx) (flags : Nat) :=
  if hasAnyoneCanPay flags then zeroHash else hash (prevoutBytes t)

def hashSequence (hash : Hash) (t : Tx) (flags : Nat) :=
  if hasAnyoneCanPay flags || baseType flags == sighashSingle || baseType flags == sighashNone
  then zeroHash else hash (sequenceBytes t)

def hashOutputs (hash : Hash) (t : Tx) (i flags : Nat) :=
  if baseType flags == sighashNone then zeroHash
  else if baseType flags == sighashSingle then
    match t.outputs[i]? with
    | some o => hash (encodeOutput o)
    | none => zeroHash
  else hash (outputBytes t)

/-- Supply the raw scriptCode after applying the executed code separator rule.
An invalid index returns the empty list. -/
def bip143Preimage (hash : Hash) (t : Tx) (i : Nat) (sc : Bytes) (value flags : Nat) : Bytes :=
  match t.inputs[i]? with
  | none => []
  | some x =>
    encodeLE 4 t.version ++ hashPrevouts hash t flags ++ hashSequence hash t flags ++
    encodeOutPoint x.prevOut ++ encodeVarBytes sc ++ encodeLE 8 value ++
    encodeLE 4 x.sequence ++ hashOutputs hash t i flags ++ encodeLE 4 t.lockTime ++
    encodeLE 4 flags

theorem bip143Preimage_layout (hash : Hash) (t : Tx) (i : Nat) (sc : Bytes)
    (value flags : Nat) (hi : i < t.inputs.length) :
    bip143Preimage hash t i sc value flags =
    encodeLE 4 t.version ++ hashPrevouts hash t flags ++ hashSequence hash t flags ++
    (t.inputs[i].prevOut.txid ++ encodeLE 4 t.inputs[i].prevOut.vout) ++
    (encodeCompactSize sc.length ++ sc) ++ encodeLE 8 value ++
    encodeLE 4 t.inputs[i].sequence ++ hashOutputs hash t i flags ++
    encodeLE 4 t.lockTime ++ encodeLE 4 flags := by
  rw [bip143Preimage, List.getElem?_eq_getElem hi]
  rfl

/-- The data a version-zero witness digest commits to in each input. -/
def TxIn.unsigned (x : TxIn) := { x with scriptSig := [] }
def Tx.Unsigned (t : Tx) := ∀ x ∈ t.inputs, x.scriptSig = []

private theorem inputs_equal {a b : List TxIn}
    (ha : ∀ x ∈ a, x.WellFormed) (hb : ∀ x ∈ b, x.WellFormed)
    (points : a.flatMap (fun x => encodeOutPoint x.prevOut) =
              b.flatMap (fun x => encodeOutPoint x.prevOut))
    (seqs : a.flatMap (fun x => encodeLE 4 x.sequence) =
            b.flatMap (fun x => encodeLE 4 x.sequence)) :
    a.map TxIn.unsigned = b.map TxIn.unsigned := by
  induction a generalizing b with
  | nil =>
    cases b with
    | nil => rfl
    | cons y ys => simp [encodeLE] at seqs
  | cons x xs ih =>
    cases b with
    | nil => simp [encodeLE] at seqs
    | cons y ys =>
      have hx := ha x (by simp)
      have hy := hb y (by simp)
      rw [List.flatMap_cons, List.flatMap_cons] at points seqs
      obtain ⟨ep, ps⟩ := parse_unique (parseOutPoint_encode hx.1 _)
        (parseOutPoint_encode hy.1 _) points
      obtain ⟨es, ss⟩ := parse_unique (parseLE_encodeLE (w := 4) hx.2.2 _)
        (parseLE_encodeLE (w := 4) hy.2.2 _) seqs
      rw [List.map_cons, List.map_cons, ih (fun z hz => ha z (by simp [hz]))
        (fun z hz => hb z (by simp [hz])) ps ss]
      simp [TxIn.unsigned, ep, es]

private theorem outputs_equal {a b : List TxOut}
    (ha : ∀ x ∈ a, x.WellFormed) (hb : ∀ x ∈ b, x.WellFormed)
    (e : a.flatMap encodeOutput = b.flatMap encodeOutput) : a = b := by
  induction a generalizing b with
  | nil =>
    cases b with
    | nil => rfl
    | cons => simp [encodeOutput, encodeLE] at e
  | cons x xs ih =>
    cases b with
    | nil => simp [encodeOutput, encodeLE] at e
    | cons y ys =>
      rw [List.flatMap_cons, List.flatMap_cons] at e
      obtain ⟨eo, es⟩ := parse_unique (parseOutput_encode (ha x (by simp)) _)
        (parseOutput_encode (hb y (by simp)) _) e
      rw [eo, ih (fun z hz => ha z (by simp [hz])) (fun z hz => hb z (by simp [hz])) es]

/-- A local hypothesis usable with finite sets of messages. -/
def Separates (hash : Hash) (x y : Bytes) := hash x = hash y → x = y

variable {hash : Hash} {a b : Tx} {i j v u : Nat} {sc sd : Bytes}

theorem bip143_all_signed_fields (width : ∀ bs, (hash bs).length = 32)
    (points : Separates hash (prevoutBytes a) (prevoutBytes b))
    (seqs : Separates hash (sequenceBytes a) (sequenceBytes b))
    (outs : Separates hash (outputBytes a) (outputBytes b))
    (ha : a.WellFormed) (hb : b.WellFormed)
    (hi : i < a.inputs.length) (hj : j < b.inputs.length)
    (hv : v < 2^64) (hu : u < 2^64) (hs : sc.length < 2^64) (hd : sd.length < 2^64)
    (e : bip143Preimage hash a i sc v sighashAll = bip143Preimage hash b j sd u sighashAll) :
    a.version = b.version ∧ a.lockTime = b.lockTime ∧
    a.inputs.map TxIn.unsigned = b.inputs.map TxIn.unsigned ∧ a.outputs = b.outputs ∧
    a.inputs[i].unsigned = b.inputs[j].unsigned ∧ sc = sd ∧ v = u := by
  have hx := ha.inputs _ (List.getElem_mem hi)
  have hy := hb.inputs _ (List.getElem_mem hj)
  simp only [bip143Preimage, List.getElem?_eq_getElem hi, List.getElem?_eq_getElem hj,
    List.append_assoc] at e
  obtain ⟨ver, e⟩ := parse_unique (parseLE_encodeLE (w := 4) ha.version _)
    (parseLE_encodeLE (w := 4) hb.version _) e
  obtain ⟨hp, e⟩ := parse_unique (parseBytes_append (width (prevoutBytes a)) _)
    (parseBytes_append (width (prevoutBytes b)) _) e
  obtain ⟨hq, e⟩ := parse_unique (parseBytes_append (width (sequenceBytes a)) _)
    (parseBytes_append (width (sequenceBytes b)) _) e
  obtain ⟨op, e⟩ := parse_unique (parseOutPoint_encode hx.1 _) (parseOutPoint_encode hy.1 _) e
  obtain ⟨script, e⟩ := encodeVarBytes_prefix_injective hs hd e
  obtain ⟨value, e⟩ := parse_unique (parseLE_encodeLE (w := 8) hv _)
    (parseLE_encodeLE (w := 8) hu _) e
  obtain ⟨seq, e⟩ := parse_unique (parseLE_encodeLE (w := 4) hx.2.2 _)
    (parseLE_encodeLE (w := 4) hy.2.2 _) e
  obtain ⟨ho, e⟩ := parse_unique (parseBytes_append (width (outputBytes a)) _)
    (parseBytes_append (width (outputBytes b)) _) e
  obtain ⟨lock, _⟩ := parse_unique (parseLE_encodeLE (w := 4) ha.lockTime _)
    (parseLE_encodeLE (w := 4) hb.lockTime _) e
  refine ⟨ver, lock, inputs_equal ha.inputs hb.inputs (points hp) (seqs hq),
    outputs_equal ha.outputs hb.outputs (outs ho), ?_, script, value⟩
  simp [TxIn.unsigned, op, seq]

private theorem unsigned_id {t : Tx} (h : t.Unsigned) {x : TxIn} (hx : x ∈ t.inputs) :
    x.unsigned = x := by
  simp [TxIn.unsigned, ← h x hx]

private theorem map_unsigned {t : Tx} (h : t.Unsigned) :
    t.inputs.map TxIn.unsigned = t.inputs :=
  by
    have e : t.inputs.map TxIn.unsigned = t.inputs.map id :=
      List.map_congr_left fun _ hx => unsigned_id h hx
    simpa using e

theorem bip143_preimage_all_injective (width : ∀ bs, (hash bs).length = 32)
    (points : Separates hash (prevoutBytes a) (prevoutBytes b))
    (seqs : Separates hash (sequenceBytes a) (sequenceBytes b))
    (outs : Separates hash (outputBytes a) (outputBytes b))
    (preimages : Separates hash (bip143Preimage hash a i sc v sighashAll)
      (bip143Preimage hash b j sd u sighashAll))
    (ha : a.WellFormed) (hb : b.WellFormed) (ua : a.Unsigned) (ub : b.Unsigned)
    (hi : i < a.inputs.length) (hj : j < b.inputs.length)
    (hv : v < 2^64) (hu : u < 2^64) (hs : sc.length < 2^64) (hd : sd.length < 2^64)
    (e : hash (bip143Preimage hash a i sc v sighashAll) =
         hash (bip143Preimage hash b j sd u sighashAll)) :
    a.version = b.version ∧ a.lockTime = b.lockTime ∧ a.inputs = b.inputs ∧
    a.outputs = b.outputs ∧ a.inputs[i]? = b.inputs[j]? ∧ sc = sd ∧ v = u := by
  have facts := bip143_all_signed_fields width points seqs outs
    ha hb hi hj hv hu hs hd (preimages e)
  rw [map_unsigned ua, map_unsigned ub, unsigned_id ua (List.getElem_mem hi),
    unsigned_id ub (List.getElem_mem hj)] at facts
  simpa only [List.getElem?_eq_getElem hi, List.getElem?_eq_getElem hj, Option.some.injEq]
    using facts

theorem bip143_preimage_binds_outflow_and_script (width : ∀ bs, (hash bs).length = 32)
    (points : Separates hash (prevoutBytes a) (prevoutBytes b))
    (seqs : Separates hash (sequenceBytes a) (sequenceBytes b))
    (outs : Separates hash (outputBytes a) (outputBytes b))
    (preimages : Separates hash (bip143Preimage hash a i sc v sighashAll)
      (bip143Preimage hash b j sd u sighashAll))
    (ha : a.WellFormed) (hb : b.WellFormed) (ua : a.Unsigned) (ub : b.Unsigned)
    (hi : i < a.inputs.length) (hj : j < b.inputs.length)
    (hv : v < 2^64) (hu : u < 2^64) (hs : sc.length < 2^64) (hd : sd.length < 2^64)
    (e : hash (bip143Preimage hash a i sc v sighashAll) =
         hash (bip143Preimage hash b j sd u sighashAll)) :
    a.outputs = b.outputs ∧ v = u ∧ sc = sd ∧ a.inputs[i]? = b.inputs[j]? := by
  obtain ⟨_, _, _, outs, selected, script, value⟩ :=
    bip143_preimage_all_injective width points seqs outs preimages ha hb ua ub hi hj hv hu hs hd e
  exact ⟨outs, value, script, selected⟩

private def sampleTx (unlock : Bytes) : Tx :=
  ⟨2, [⟨⟨List.replicate 32 0, 0⟩, unlock, 1⟩], [⟨1, [81]⟩], [], 0⟩

private theorem sample_valid (unlock : Bytes) (h : unlock.length < 2^64) :
    (sampleTx unlock).WellFormed := by
  constructor <;> simp [sampleTx, TxIn.WellFormed, OutPoint.WellFormed, TxOut.WellFormed, h]

/-- Even the unhashed preimage cannot distinguish different unlocking scripts. -/
theorem bip143_scriptSig_counterexample (f : Hash) :
    ∃ x y : Tx, x.WellFormed ∧ y.WellFormed ∧ 0 < x.inputs.length ∧ 0 < y.inputs.length ∧
      x.inputs ≠ y.inputs ∧ x.inputs[0]? ≠ y.inputs[0]? ∧
      bip143Preimage f x 0 [81] 1 sighashAll = bip143Preimage f y 0 [81] 1 sighashAll :=
  ⟨sampleTx [], sampleTx [81], sample_valid _ (by decide), sample_valid _ (by decide),
    by decide, by decide, by decide, by decide, rfl⟩

end BtcCodec
