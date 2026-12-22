import BtcCodec.Vectors

/-- Audit each executable's import closure separately because both declare `main`. -/
private def audit (entry : String) : IO Unit := do
  let program := s!"import {entry}\n" ++ r#"
import Lean.Elab.Command
import Lean.Util.CollectAxioms
open Lean
run_cmd do
  let env ← getEnv
  let modules := env.header.moduleNames
  for file in ← System.FilePath.walkDir "BtcCodec" do
    if file.extension == some "lean" then
      let name := String.intercalate "." (file.withExtension "").components
      unless name.toName == `BtcCodec.AxiomAudit || modules.contains name.toName do
        throwError m!"module missing from replay and audit: {name}"
  for file in ← System.FilePath.readDir "." do
    if file.path.extension == some "lean" then
      let name := (System.FilePath.mk file.fileName).withExtension "" |>.toString.toName
      unless name == `VectorsMain || modules.contains name do
        throwError m!"module missing from replay and audit: {name}"
  let mut count := 0
  let mut forbidden := false
  for mod in env.header.modules, data in env.header.moduleData do
    unless (`BtcCodec).isPrefixOf mod.module || mod.module == `VectorsMain do continue
    for name in data.constNames do
      count := count + 1
      for dep in ← collectAxioms name do
        unless [`propext, `Classical.choice, `Quot.sound].contains dep do
          logError m!"forbidden dependency {dep} in {name}"
          forbidden := true
  if count == 0 then throwError "empty declaration audit"
  if forbidden then throwError "axiom audit failed"
  IO.println s!"audited {count} declarations"
"#
  let result ← IO.Process.output { cmd := "lean", args := #["--stdin"] } (some program)
  IO.print result.stdout
  if result.exitCode != 0 then throw (IO.userError (entry ++ " audit failed: " ++ result.stderr))

def main : IO Unit := do
  audit "BtcCodec.AxiomAudit"
  audit "VectorsMain"
