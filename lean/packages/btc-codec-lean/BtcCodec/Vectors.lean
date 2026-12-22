import BtcCodec

namespace BtcCodec.Vectors

private def nibble (c : Char) : Option Nat :=
  if '0' ≤ c ∧ c ≤ '9' then some (c.toNat - 48)
  else if 'a' ≤ c ∧ c ≤ 'f' then some (c.toNat - 87)
  else none

private def readHex : List Char → Option Bytes
  | [] => some []
  | a :: b :: rest => do
    return ((← nibble a) * 16 + (← nibble b)).toUInt8 :: (← readHex rest)
  | [_] => none

private def unhex (s : String) : IO Bytes := do
  let some bs := readHex s.toList | throw (IO.userError "invalid hex fixture")
  return bs

private def digit (n : Nat) : Char := Char.ofNat (if n < 10 then n + 48 else n + 87)
private def hex (bs : Bytes) := String.ofList (bs.flatMap fun x =>
  [digit (x.toNat / 16), digit (x.toNat % 16)])

private def check (name : String) (ok : Bool) : IO Unit := do
  unless ok do throw (IO.userError ("vector failed: " ++ name))

-- Only fixed ASCII labels and hex strings enter this writer.
private def quoted (s : String) := "\"" ++ s ++ "\""
private def row (fields : List (String × String)) :=
  "{" ++ String.intercalate "," (fields.map fun (k,v) => quoted k ++ ":" ++ v) ++ "}"

-- Public domain examples from BIP-143. Script constants omit their CompactSize byte.
private def keyTx := "0100000002fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f0000000000eeffffffef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a0100000000ffffffff02202cb206000000001976a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac9093510d000000001976a9143bde42dbee7e4dbe6a21b2d50ce2f0167faa815988ac11000000"
private def keySigned := "01000000000102fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f00000000494830450221008b9d1dc26ba6a9cb62127b02742fa9d754cd3bebf337f7a55d114c8e5cdd30be022040529b194ba3f9281a99f2b1c0a19c0489bc22ede944ccf4ecbab4cc618ef3ed01eeffffffef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a0100000000ffffffff02202cb206000000001976a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac9093510d000000001976a9143bde42dbee7e4dbe6a21b2d50ce2f0167faa815988ac000247304402203609e17b84f6a7d30c80bfa610b5b4542f32a8a0d5447a12fb1366d7f01cc44a0220573a954c4518331561406f90300e8f3358f51928d43c212a8caed02de67eebee0121025476c2e83188368da1ff3e292e7acafcdb3566bb0ad253f62fc70f07aeee635711000000"
private def scriptTx := "0100000002fe3dc9208094f3ffd12645477b3dc56f60ec4fa8e6f5d67c565d1c6b9216b36e0000000000ffffffff0815cf020f013ed6cf91d29f4202e8a58726b1ac6c79da47c23d1bee0a6925f80000000000ffffffff0100f2052a010000001976a914a30741f8145e5acadf23f751864167f32e0963f788ac00000000"
private def scriptSigned := "01000000000102fe3dc9208094f3ffd12645477b3dc56f60ec4fa8e6f5d67c565d1c6b9216b36e000000004847304402200af4e47c9b9629dbecc21f73af989bdaa911f7e6f6c2e9394588a3aa68f81e9902204f3fcf6ade7e5abb1295b6774c8e0abd94ae62217367096bc02ee5e435b67da201ffffffff0815cf020f013ed6cf91d29f4202e8a58726b1ac6c79da47c23d1bee0a6925f80000000000ffffffff0100f2052a010000001976a914a30741f8145e5acadf23f751864167f32e0963f788ac000347304402200de66acf4527789bfda55fc5459e214fa6083f936b430a762c629656216805ac0220396f550692cd347171cbc1ef1f51e15282e837bb2b30860dc77c8f78bc8501e503473044022027dc95ad6b740fe5129e7e62a75dd00f291a2aeb1200b84b09d9e3789406b6c002201a9ecd315dd6a0e632ab20bbb98948bc0c6fb204f2c286963bb48517a7058e27034721026dccc749adc2a9d0d89497ac511f760f45c47dc5ed9cf352a58ac706453880aeadab210255a9626aebf5e29c0e6538428ba0d1dcf6ca98ffdf086aa8ced5e0d0215ea465ac00000000"
private def wrappedTx := "010000000136641869ca081e70f394c6948e8af409e18b619df2ed74aa106c1ca29787b96e0100000000ffffffff0200e9a435000000001976a914389ffce9cd9ae88dcc0631e88a821ffdbe9bfe2688acc0832f05000000001976a9147480a33f950689af511e6e84c138dbbd3c3ee41588ac00000000"
private def wrappedScript := "56210307b8ae49ac90a048e9b53357a2354b3334e9c8bee813ecb98e99a7e07e8c3ba32103b28f0c28bfab54554ae8c658ac5c3e0ce6e79ad336331f78c428dd43eea8449b21034b8113d703413d57761b8b9781957b8c0ac1dfe69f492580ca4195f50376ba4a21033400f6afecb833092a9a21cfdf1ed1376e58c5d1f47de74683123987e967a8f42103a6d48b1131e94ba04d9737d61acdaa1322008af9602b3b14862c07a1789aac162102d8b661b0b3302ee2f162b09e07a55ad5dfbe673a9f01d9f0c19617681024306b56ae"

private structure SigningCase where
  kind : String
  wire : String
  index : Nat
  script : String
  amount : Nat
  flags : Nat
  digest : String
  preimage : Option String := none

private def signingCases : List SigningCase := [
  ⟨"p2wpkh", keyTx, 1, "76a9141d0f172a0ecb48aee1be1f2687d2963ae33f71a188ac", 600000000, 1,
    "c37af31116d1b27caf68aae9e3ac82f1477929014d5b917657d0eb49478cb670",
    some "0100000096b827c8483d4e9b96712b6713a7b68d6e8003a781feba36c31143470b4efd3752b0a642eea2fb7ae638c36f6252b6750293dbe574a806984b8e4d8548339a3bef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a010000001976a9141d0f172a0ecb48aee1be1f2687d2963ae33f71a188ac0046c32300000000ffffffff863ef3e1a92afbfdb97f31ad0fc7683ee943e9abcf2501590ff8f6551f47e5e51100000001000000"⟩,
  ⟨"p2wsh", scriptTx, 1, "21026dccc749adc2a9d0d89497ac511f760f45c47dc5ed9cf352a58ac706453880aeadab210255a9626aebf5e29c0e6538428ba0d1dcf6ca98ffdf086aa8ced5e0d0215ea465ac", 4900000000, 3,
    "82dde6e4f1e94d02c2b7ad03d2115d691f48d064e9d52f58194a6637e4194391",
    some "01000000ef546acf4a020de3898d1b8956176bb507e6211b5ed3619cd08b6ea7e2a09d4100000000000000000000000000000000000000000000000000000000000000000815cf020f013ed6cf91d29f4202e8a58726b1ac6c79da47c23d1bee0a6925f8000000004721026dccc749adc2a9d0d89497ac511f760f45c47dc5ed9cf352a58ac706453880aeadab210255a9626aebf5e29c0e6538428ba0d1dcf6ca98ffdf086aa8ced5e0d0215ea465ac0011102401000000ffffffff00000000000000000000000000000000000000000000000000000000000000000000000003000000"⟩,
  ⟨"p2wsh", scriptTx, 1, "210255a9626aebf5e29c0e6538428ba0d1dcf6ca98ffdf086aa8ced5e0d0215ea465ac", 4900000000, 3,
    "fef7bd749cce710c5c052bd796df1af0d935e59cea63736268bcbe2d2134fc47",
    some "01000000ef546acf4a020de3898d1b8956176bb507e6211b5ed3619cd08b6ea7e2a09d4100000000000000000000000000000000000000000000000000000000000000000815cf020f013ed6cf91d29f4202e8a58726b1ac6c79da47c23d1bee0a6925f80000000023210255a9626aebf5e29c0e6538428ba0d1dcf6ca98ffdf086aa8ced5e0d0215ea465ac0011102401000000ffffffff00000000000000000000000000000000000000000000000000000000000000000000000003000000"⟩,
  ⟨"p2sh-p2wsh", wrappedTx, 0, wrappedScript, 987654321, 1,
    "185c0be5263dce5b4bb50a047973c1b6272bfbd0103a89444597dc40b248ee7c", none⟩,
  ⟨"p2sh-p2wsh", wrappedTx, 0, wrappedScript, 987654321, 2,
    "e9733bc60ea13c95c6527066bb975a2ff29a925e80aa14c213f686cbae5d2f36", none⟩,
  ⟨"p2sh-p2wsh", wrappedTx, 0, wrappedScript, 987654321, 3,
    "1e1f1c303dc025bd664acb72e583e933fae4cff9148bf78c157d1e8f78530aea", none⟩,
  ⟨"p2sh-p2wsh", wrappedTx, 0, wrappedScript, 987654321, 129,
    "2a67f03e63a6a422125878b40b82da593be8d4efaafe88ee528af6e5a9955c6e", none⟩,
  ⟨"p2sh-p2wsh", wrappedTx, 0, wrappedScript, 987654321, 130,
    "781ba15f3779d5542ce8ecb5c18716733a5ee42a6f51488ec96154934e2c890a", none⟩,
  ⟨"p2sh-p2wsh", wrappedTx, 0, wrappedScript, 987654321, 131,
    "511e8e52ed574121fc1b654970395502128263f62662e076dc6baf05c2e6a99b", none⟩]

private def signingRow (c : SigningCase) : IO String := do
  let some tx := parseTx (← unhex c.wire) | throw (IO.userError "unsigned transaction")
  let pre := bip143Preimage dsha256 tx c.index (← unhex c.script) c.amount c.flags
  let digest := hex (dsha256 pre)
  check (c.kind ++ " sighash " ++ toString c.flags) (digest == c.digest)
  if let some expected := c.preimage then check "preimage" (hex pre == expected)
  return row [("type", quoted "bip143"), ("kind", quoted c.kind), ("tx", quoted c.wire),
    ("index", toString c.index), ("scriptCode", quoted c.script), ("amount", toString c.amount),
    ("flags", toString c.flags), ("preimage", quoted (hex pre)), ("digest", quoted digest)]

private def compactRows : IO (List String) := do
  let canonical : List (Nat × String) := [
    (0, "00"), (252, "fc"), (253, "fdfd00"), (65535, "fdffff"),
    (65536, "fe00000100"), (4294967295, "feffffffff"),
    (4294967296, "ff0000000001000000"), (18446744073709551615, "ffffffffffffffffff")]
  let valid ← canonical.mapM fun (n, s) => do
    let bs ← unhex s
    check "compact encoding" (encodeCompactSize n == bs)
    check "compact parsing" (parseCompactSize (bs ++ [42]) == some (n, [42]))
    return row [("type", quoted "compactSize"), ("hex", quoted s), ("value", toString n)]
  let invalid ← ["", "fdfc00", "feffff0000", "ffffffffff00000000",
      "fd01", "fe000001", "ff00000000010000"].mapM fun s => do
    check "invalid compact size" ((parseCompactSize (← unhex s)).isNone)
    return row [("type", quoted "compactSize"), ("hex", quoted s), ("value", "null")]
  return valid ++ invalid

private def txRows : IO (List String) := do
  let good ← [(keyTx, false), (keySigned, true), (scriptTx, false), (scriptSigned, true)].mapM
    fun (s, wit) => do
      let some t := parseTx (← unhex s) | throw (IO.userError "transaction parsing")
      check "witness framing" (t.witnesses.isEmpty != wit)
      let bs := if wit then serializeSegwit t else serializeLegacy t
      check "transaction bytes" (hex bs == s && parseTx bs == some t)
      return row [("type", quoted "tx"), ("hex", quoted s), ("segwit", toString wit),
        ("stripped", quoted (hex (serializeLegacy t))), ("valid", "true")]
  let body := (keyTx.drop 8).toString
  let empty := "010000000001" ++ (body.dropEnd 8).toString ++ "000011000000"
  let bad ← [keyTx ++ "00", (keySigned.dropEnd 2).toString, empty,
    "010000000002" ++ (keySigned.drop 12).toString,
    "01000000fd0200" ++ (body.drop 2).toString, "01000000ffffffffffffffffff"].mapM fun s => do
      check "invalid transaction" ((parseTx (← unhex s)).isNone)
      return row [("type", quoted "tx"), ("hex", quoted s), ("valid", "false")]
  return good ++ bad

private def dustRows : IO (List String) := do
  let h : Bytes := List.replicate 20 0
  let w : Bytes := List.replicate 32 0
  let cases : List (String × Bytes × Nat) := [
    ("p2wpkh", [0,20] ++ h, 294), ("p2wsh", [0,32] ++ w, 330), ("p2tr", [81,32] ++ w, 330),
    ("p2sh", [169,20] ++ h ++ [135], 540), ("p2pkh", [118,169,20] ++ h ++ [136,172], 546),
    ("opReturn", [106], 0)]
  let mut rows := []
  for (name, script, n) in cases do
    check "dust threshold" (dustThreshold script == n)
    for amount in (if n == 0 then [0, 1] else [n-1, n]) do
      let ok := aboveDust dustRelayFee ⟨amount, script⟩
      check "dust boundary" (ok == decide (0 < amount ∧ n ≤ amount))
      rows := row [("type", quoted "dust"), ("kind", quoted name), ("script", quoted (hex script)),
        ("relay", toString dustRelayFee), ("threshold", toString n), ("amount", toString amount),
        ("aboveDust", toString ok)] :: rows
  check "dust rounding" (dustThresholdAt 1 [81] == 1)
  return rows.reverse

def verify : IO String := do
  let rows := (← compactRows) ++ (← txRows) ++ (← signingCases.mapM signingRow) ++ (← dustRows)
  IO.println s!"{rows.length} vectors passed"
  return "[\n  " ++ String.intercalate ",\n  " rows ++ "\n]\n"

def run (args : List String) : IO Unit := do
  let data ← verify
  match args with
  | [] => pure ()
  | ["--export-json", path] => IO.FS.writeFile path data
  | _ => throw (IO.userError "usage: codec-vectors [--export-json FILE]")

end BtcCodec.Vectors
