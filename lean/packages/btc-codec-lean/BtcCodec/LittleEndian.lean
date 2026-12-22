namespace BtcCodec

abbrev Bytes := List UInt8
abbrev Parser (α : Type) := Bytes → Option (α × Bytes)

def toByteArray (bs : Bytes) : ByteArray := ⟨bs.toArray⟩
def fromByteArray (bs : ByteArray) : Bytes := bs.data.toList

@[simp] theorem from_toByteArray (bs : Bytes) : fromByteArray (toByteArray bs) = bs := by
  simp [fromByteArray, toByteArray]

def encodeLE : Nat → Nat → Bytes
  | 0, _ => []
  | w+1, n => n.toUInt8 :: encodeLE w (n / 256)

def decodeLE : Bytes → Nat
  | [] => 0
  | x :: xs => x.toNat + 256 * decodeLE xs

@[simp] theorem encodeLE_length (w n : Nat) : (encodeLE w n).length = w := by
  induction w generalizing n <;> simp_all [encodeLE]

theorem decodeLE_encodeLE {w n : Nat} (h : n < 2 ^ (8 * w)) :
    decodeLE (encodeLE w n) = n := by
  induction w generalizing n with
  | zero => simp at h; simp [encodeLE, decodeLE, h]
  | succ w ih =>
    rw [Nat.mul_succ, Nat.pow_add] at h
    rw [encodeLE, decodeLE, ih (by exact (Nat.div_lt_iff_lt_mul (by decide)).mpr h)]
    exact Nat.mod_add_div n 256

theorem encodeLE_injective {w a b : Nat} (ha : a < 2 ^ (8 * w)) (hb : b < 2 ^ (8 * w))
    (e : encodeLE w a = encodeLE w b) : a = b := by
  simpa only [decodeLE_encodeLE ha, decodeLE_encodeLE hb] using congrArg decodeLE e

def parseBytes (n : Nat) : Parser Bytes := fun bs =>
  let xs := bs.take n
  if xs.length = n then some (xs, bs.drop n) else none

theorem parseBytes_append {xs : Bytes} {n : Nat} (h : xs.length = n) (rest : Bytes) :
    parseBytes n (xs ++ rest) = some (xs, rest) := by
  subst n
  simp [parseBytes]

def parseLE (w : Nat) : Parser Nat := fun bs =>
  (parseBytes w bs).map fun (xs, rest) => (decodeLE xs, rest)

theorem parseLE_encodeLE {w n : Nat} (h : n < 2 ^ (8 * w)) (rest : Bytes) :
    parseLE w (encodeLE w n ++ rest) = some (n, rest) := by
  rw [parseLE, parseBytes_append (encodeLE_length _ _)]
  simp [decodeLE_encodeLE h]

theorem parse_unique {α : Type} {p : Parser α} {a b : α} {xs ys r s : Bytes}
    (ha : p xs = some (a, r)) (hb : p ys = some (b, s)) (e : xs = ys) :
    a = b ∧ r = s := by
  rw [e, hb] at ha
  exact (Prod.mk.inj (Option.some.inj ha.symm))

end BtcCodec
