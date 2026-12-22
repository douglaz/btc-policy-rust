import BtcCodec.CompactSize

namespace BtcCodec

def encodeVarBytes (bs : Bytes) := encodeCompactSize bs.length ++ bs

def parseVarBytes : Parser Bytes := fun bs =>
  (parseCompactSize bs).bind fun (n, rest) => parseBytes n rest

theorem parseVarBytes_encodeVarBytes {bs : Bytes} (h : bs.length < 2 ^ 64) (rest : Bytes) :
    parseVarBytes (encodeVarBytes bs ++ rest) = some (bs, rest) := by
  rw [parseVarBytes, encodeVarBytes, List.append_assoc, parseCompactSize_encodeCompactSize h]
  exact parseBytes_append rfl rest

theorem encodeVarBytes_prefix_injective {a b r s : Bytes}
    (ha : a.length < 2 ^ 64) (hb : b.length < 2 ^ 64)
    (e : encodeVarBytes a ++ r = encodeVarBytes b ++ s) : a = b ∧ r = s :=
  parse_unique (parseVarBytes_encodeVarBytes ha r) (parseVarBytes_encodeVarBytes hb s) e

theorem encodeVarBytes_injective {a b : Bytes}
    (ha : a.length < 2 ^ 64) (hb : b.length < 2 ^ 64)
    (e : encodeVarBytes a = encodeVarBytes b) : a = b :=
  (encodeVarBytes_prefix_injective (r := []) (s := []) ha hb (by rw [e])).1

end BtcCodec
