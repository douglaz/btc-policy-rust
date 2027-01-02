import Lean
import Lean.Util.CollectAxioms
import PolicyProofs
import PolicyFfi

open Lean

-- CNF-72. Vary just one accounting counter and test both sides of every boundary.
open PolicyCore.Revision5 in
#guard
  let ceilings : List (Nat × (Nat → History)) :=
    [(4096, fun n => { records := n }), (262144, fun n => { refs := n }),
     (65536, fun n => { entries := n }), (262144, fun n => { edges := n }),
     (134217728, fun n => { bytes := n })]
  let levels := [(50, 0), (80, 50), (95, 80)]
  ceilings.all fun (ceiling, counter) =>
    levels.all fun (level, below) =>
      let first := (ceiling * level + 99) / 100
      (counter first).used == level && (counter (first - 1)).used == below

private def allowedAxioms : List Name :=
  [``propext, ``Classical.choice, ``Quot.sound]

private def requiredTheorems : List Name :=
  [ ``PolicyProofs.dust_p2wpkh_exact
  , ``PolicyProofs.dust_p2wsh_exact
  , ``PolicyProofs.dust_p2tr_exact
  , ``PolicyProofs.dust_p2sh_exact
  , ``PolicyProofs.dust_p2pkh_exact
  , ``PolicyProofs.dust_op_return_zero
  , ``BtcCodec.bip143_all_signed_fields
  , ``BtcCodec.parseTx_serializeSegwit
  , ``BtcCodec.parseCompactSize_encodeCompactSize
  , ``PolicyProofs.revision5_lockdown_irreversible
  , ``PolicyProofs.revision5_pre_horizon_silence
  , ``PolicyProofs.revision5_armed_blocks_hot
  , ``PolicyProofs.revision5_escape_requires_lockdown
  , ``PolicyProofs.revision5_settled_blocks_hot
  , ``PolicyProofs.revision5_only_the_window_ends_an_escape
  , ``PolicyProofs.revision5_release_binds_one_commitment
  , ``PolicyProofs.revision5_release_leaves_no_trace
  , ``PolicyProofs.revision5_branches_exclusive
  , ``PolicyProofs.revision5_accepted_spend_fits
  , ``PolicyProofs.revision5_accepted_pair_spends_the_same_coins
  , ``PolicyProofs.revision5_hot_window
  , ``PolicyProofs.revision5_hot_window_bound
  , ``PolicyProofs.revision5_refund_is_unexposed
  , ``PolicyProofs.revision5_escape_row_lives_to_its_close
  , ``PolicyProofs.revision5_windows_held
  , ``PolicyProofs.revision5_row_leaves_by_its_own_times
  , ``PolicyProofs.revision5_armed_cutoff_never_extends
  , ``PolicyProofs.revision5_a_closed_window_stays_closed
  , ``PolicyProofs.revision5_holder_holds_windows
  , ``PolicyProofs.revision5_pair_bit_reads_every_record
  , ``PolicyProofs.revision5_deadline_reads_every_record
  , ``PolicyProofs.revision5_lockdown_ends_no_pending_decision
  , ``PolicyProofs.revision5_a_poisoned_node_counts_no_holder
  , ``PolicyProofs.revision5_a_corrected_clock_is_followed
  , ``PolicyProofs.revision5_pruned_nonce_stays_expired
  , ``PolicyProofs.revision5_refresh_refusal_ignores_the_arm
  , ``PolicyProofs.revision5_refresh_answers_hide_the_arm
  , ``PolicyProofs.revision5_ratchet_outlives_a_corrected_clock
  , ``PolicyProofs.revision5_channel_clock_is_its_own
  , ``PolicyProofs.revision5_no_escape_before_its_window
  , ``PolicyProofs.revision5_spend_relay_gates
  , ``PolicyProofs.revision5_staged_gates_relay
  , ``PolicyProofs.revision5_policy_refusal_private
  , ``PolicyProofs.revision5_full_outbox_refuses
  , ``PolicyProofs.revision5_remember_answers_by_gate
  , ``PolicyProofs.revision5_early_refusal_names_only_a_retained_pair
  , ``PolicyProofs.revision5_only_an_exact_key_binds
  , ``PolicyProofs.revision5_arm_records_the_intent
  , ``PolicyProofs.revision5_a_marked_pair_arms_at_every_decision
  , ``PolicyProofs.revision5_only_a_right_pin_waits
  , ``PolicyProofs.revision5_ruling_reads_no_pin
  , ``PolicyProofs.revision5_a_ruling_blocks_refresh
  , ``PolicyProofs.revision5_only_its_end_releases_a_ruling
  , ``PolicyProofs.revision5_a_ruling_is_held_for_its_request
  , ``PolicyProofs.revision5_step_bounds_history
  , ``PolicyProofs.revision5_history_bound
  , ``PolicyProofs.revision5_full_history_refuses
  , ``PolicyProofs.revision5_exact_replay_is_not_charged
  , ``PolicyProofs.revision5_admission_relay
  , ``PolicyProofs.revision5_violating_spend_stays_local
  , ``PolicyProofs.revision5_violation_preserved
  , ``PolicyProofs.revision5_violation_order
  , ``PolicyProofs.revision5_retained_key_repeats
  , ``PolicyProofs.revision5_repeat_is_verbatim
  , ``PolicyProofs.revision5_acceptance_retained
  , ``PolicyProofs.revision5_export_window
  , ``PolicyProofs.exhibit_repeated_decisions_keep_no_old_row
  , ``PolicyProofs.exhibit_an_escape_spends_the_coins_of_its_spend
  ]

private def underLambdas : Expr → Expr
  | .lam _ _ body _ => underLambdas body
  | e => e

/-- Whether `impl` is the override that Lean itself writes for `T.ctorIdx`, the constructor number of
an inductive type `T`. A source can declare the pair under the same names, so the bodies are read:
the kernel's must be `T.casesOn` of the last argument, giving each constructor its own number, and
the compiled one `getObjTagNat` of the last argument. Lean writes none for a single constructor. -/
private def isGeneratedCtorIdx (env : Environment) (n impl : Name) : Bool := Id.run do
  let .str t "ctorIdx" := n | return false
  let some (.inductInfo type) := env.find? t | return false
  let some (.defnInfo proved) := env.find? n | return false
  let some (.defnInfo compiled) := env.find? impl | return false
  let cases := underLambdas proved.value
  let args := cases.getAppArgs
  let major := type.numParams + 1 + type.numIndices
  let numbers := args.extract (major + 1) args.size |>.map underLambdas
  let tag := underLambdas compiled.value
  return impl == .str n "_impl" && env.getModuleIdxFor? t == env.getModuleIdxFor? n
    && type.numCtors != 1
    && cases.getAppFn.isConstOf (.str t "casesOn") && isCasesOnRecursor env (.str t "casesOn")
    && args[major]? == some (.bvar 0)
    && numbers == (Array.range type.numCtors).map mkRawNatLit
    && compiled.type == proved.type
    && proved.value.getNumHeadLambdas == major && compiled.value.getNumHeadLambdas == major
    && tag.isAppOfArity ``getObjTagNat 2 && tag.appArg! == .bvar 0

/-- Whether `n` is the body that Lean compiles for a structurally recursive function `f`: its equation
as written, with each recursive call renamed. The compiler takes `f._unsafe_rec` for any `f` that has
one, so the name alone proves nothing. -/
private def isGeneratedRec (env : Environment) (n : Name) : Bool := Id.run do
  let some f := Compiler.isUnsafeRecName? n | return false
  let some (.defnInfo proved) := env.find? f | return false
  let some (.defnInfo compiled) := env.find? n | return false
  let some written := Elab.Structural.eqnInfoExt.find? env f | return false
  return proved.safety == DefinitionSafety.safe && compiled.type == proved.type
    && compiled.value == written.value.replace fun
      | .const g us =>
        if written.declNames.contains g then some (.const (Compiler.mkUnsafeRecName g) us) else none
      | _ => none

/-- What makes the compiler run something else for `n` than the term that the kernel checked. -/
private def override? (env : Environment) (generated : NameSet) (n : Name) (info : ConstantInfo) :
    Option String := do
  if let some impl := Compiler.implementedByAttr.getParam? env n then
    if !isGeneratedCtorIdx env n impl then return "has an implemented_by attribute"
  if (getExternAttrData? env n).isSome then return "has an extern attribute"
  if (regularInitAttr.getParam? env n).isSome || (builtinInitAttr.getParam? env n).isSome then
    return "has an init attribute"
  if (Compiler.isUnsafeRecName? n).isSome then
    if isGeneratedRec env n then none else return "has the name of another function's compiled body"
  if generated.contains n then none
  match info with
  | .opaqueInfo _ => return "is opaque"
  | .defnInfo d => match d.safety with
    | .safe => none
    | .unsafe => return "is unsafe"
    | .partial => return "is partial"
  | _ => if info.isUnsafe then return "is unsafe" else none

/-- The sources that name `csimp`. A local one replaces what its own module compiles and is gone from
the compiled file, so the word itself is refused, everywhere but here. -/
private def sourcesNamingCsimp : IO (Array System.FilePath) := do
  let files ← System.FilePath.walkDir "." fun path => return path.fileName != some ".lake"
  if !files.contains ("." / "PolicyCore.lean") then
    throw <| IO.userError "policy-audit reads the Lean sources from the folder it runs in"
  files.filterM fun path => do
    if path.extension != some "lean" || path == "." / "PolicyAudit.lean" then return false
    return ((← IO.FS.readFile path).toLower.splitOn "csimp").length > 1

def main : IO UInt32 := do
  let naming ← sourcesNamingCsimp
  for path in naming do
    IO.eprintln s!"FAIL: {path} names csimp"
  initSearchPath (← findSysroot)
  let env ← importModules #[{ module := `PolicyProofs }, { module := `PolicyFfi }] {}
  let ctx : Core.Context := { fileName := "<policy-audit>", fileMap := default }
  let st : Core.State := { env := env }
  let auditAction : CoreM (Bool × Nat × Nat) := do
    let mut failed := false
    let mut checkedReq : Nat := 0
    for nm in requiredTheorems do
      match env.find? nm with
      | none =>
          IO.eprintln s!"FAIL: missing required theorem {nm}"
          failed := true
      | some (.thmInfo _) =>
          let axioms ← collectAxioms nm
          for ax in axioms do
            if !allowedAxioms.contains ax then
              IO.eprintln s!"FAIL: forbidden axiom {ax} in {nm}"
              failed := true
          checkedReq := checkedReq + 1
      | some _ =>
          IO.eprintln s!"FAIL: required declaration is not a theorem {nm}"
          failed := true
    let mut checkedDecls : Nat := 0
    for mod in env.header.modules, data in env.header.moduleData, idx in [0:env.header.modules.size] do
      let m := mod.module
      let inScope :=
        (`PolicyCore).isPrefixOf m || (`PolicyProofs).isPrefixOf m ||
        (`PolicyFfi).isPrefixOf m || (`BtcCodec).isPrefixOf m
      if !inScope then continue
      -- A `csimp` lemma is proved, but it replaces a function of any library in what the compiler runs.
      for entry in Compiler.CSimp.ext.ext.getModuleEntries env idx do
        let lemma := match entry with | .global e | .scoped _ e => e.thmName
        IO.eprintln s!"FAIL: {lemma} has a csimp attribute"
        failed := true
      let mut generated : NameSet := {}
      for nm in data.constNames do
        if let some impl := Compiler.implementedByAttr.getParam? env nm then
          if isGeneratedCtorIdx env nm impl then generated := generated.insert impl
      for nm in data.constNames do
        checkedDecls := checkedDecls + 1
        let axioms ← collectAxioms nm
        for ax in axioms do
          if !allowedAxioms.contains ax then
            IO.eprintln s!"FAIL: forbidden axiom {ax} in {nm}"
            failed := true
        if let some reason := (env.find? nm).bind (override? env generated nm) then
          IO.eprintln s!"FAIL: {nm} {reason}"
          failed := true
    return (failed, checkedReq, checkedDecls)
  let ((failed, checkedReq, checkedDecls), _) ← auditAction.toIO ctx st
  if failed || !naming.isEmpty then
    return 1
  IO.println s!"policy-audit: PASS ({checkedReq} required theorems, {checkedDecls} scoped declarations, standard axioms and no compiled override)"
  return 0
