import BtcCodec.LittleEndian

namespace BtcCodec

def compactSizeLength (n : Nat) : Nat :=
  if n < 253 then 1 else if n ≤ 0xffff then 3 else if n ≤ 0xffffffff then 5 else 9

def encodeCompactSize (n : Nat) : Bytes :=
  if n < 253 then [n.toUInt8]
  else if n ≤ 0xffff then 253 :: encodeLE 2 n
  else if n ≤ 0xffffffff then 254 :: encodeLE 4 n
  else 255 :: encodeLE 8 n

private def extended (w low : Nat) : Parser Nat := fun bs =>
  (parseLE w bs).bind fun (n, rest) =>
    if low ≤ n then some (n, rest) else none

def parseCompactSize : Parser Nat
  | [] => none
  | x :: xs =>
    if x.toNat < 253 then some (x.toNat, xs)
    else if x == 253 then extended 2 253 xs
    else if x == 254 then extended 4 65536 xs
    else extended 8 4294967296 xs

theorem encodeCompactSize_length {n : Nat} (_h : n < 2 ^ 64) :
    (encodeCompactSize n).length = compactSizeLength n := by
  unfold encodeCompactSize compactSizeLength
  split <;> simp_all <;> split <;> simp_all <;> split <;> simp_all

private theorem extended_ok {w low n : Nat} (h : n < 2 ^ (8 * w)) (rest : Bytes) :
    extended w low (encodeLE w n ++ rest) =
      if low ≤ n then some (n, rest) else none := by
  rw [extended, parseLE_encodeLE h]
  rfl

theorem parseCompactSize_encodeCompactSize {n : Nat} (h : n < 2 ^ 64) (rest : Bytes) :
    parseCompactSize (encodeCompactSize n ++ rest) = some (n, rest) := by
  unfold encodeCompactSize
  split
  · have hn : n.toUInt8.toNat = n := Nat.mod_eq_of_lt (by omega : n < 256)
    simp [parseCompactSize, *]
  split
  · change extended 2 253 (encodeLE 2 n ++ rest) = _
    rw [extended_ok (by omega), ite_eq_left (by omega)]
  split
  · change extended 4 65536 (encodeLE 4 n ++ rest) = _
    rw [extended_ok (by omega), ite_eq_left (by omega)]
  · change extended 8 4294967296 (encodeLE 8 n ++ rest) = _
    rw [extended_ok h, ite_eq_left (by omega)]

theorem encodeCompactSize_injective {a b : Nat} (ha : a < 2 ^ 64) (hb : b < 2 ^ 64)
    (e : encodeCompactSize a = encodeCompactSize b) : a = b :=
  (parse_unique (parseCompactSize_encodeCompactSize ha [])
    (parseCompactSize_encodeCompactSize hb []) (by rw [e])).1

theorem parseCompactSize_rejects_non_minimal_fd {n : Nat} (h : n < 253) (rest : Bytes) :
    parseCompactSize (253 :: (encodeLE 2 n ++ rest)) = none := by
  change extended 2 253 (encodeLE 2 n ++ rest) = _
  rw [extended_ok (by omega), ite_eq_right (by omega)]

theorem parseCompactSize_rejects_non_minimal_fe {n : Nat} (h : n < 65536) (rest : Bytes) :
    parseCompactSize (254 :: (encodeLE 4 n ++ rest)) = none := by
  change extended 4 65536 (encodeLE 4 n ++ rest) = _
  rw [extended_ok (by omega), ite_eq_right (by omega)]

theorem parseCompactSize_rejects_non_minimal_ff {n : Nat} (h : n < 4294967296) (rest : Bytes) :
    parseCompactSize (255 :: (encodeLE 8 n ++ rest)) = none := by
  change extended 8 4294967296 (encodeLE 8 n ++ rest) = _
  rw [extended_ok (by omega), ite_eq_right (by omega)]

theorem parseCompactSize_rejects_non_minimal (n : Nat) (r : Bytes) :
    (n < 253 → parseCompactSize (253 :: (encodeLE 2 n ++ r)) = none) ∧
    (n < 65536 → parseCompactSize (254 :: (encodeLE 4 n ++ r)) = none) ∧
    (n < 4294967296 → parseCompactSize (255 :: (encodeLE 8 n ++ r)) = none) :=
  ⟨fun h => parseCompactSize_rejects_non_minimal_fd h r,
   fun h => parseCompactSize_rejects_non_minimal_fe h r,
   fun h => parseCompactSize_rejects_non_minimal_ff h r⟩

end BtcCodec
