#!/usr/bin/env python3
"""Planted negative controls: the Lean proofs, the axiom audit and the chain-scan tests each reject
broken semantics."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LEAN_DIR = ROOT / "lean"


def run_control(
    name: str,
    rel_file: str,
    old: str,
    new: str,
    cmd: list[str],
    expected_substr: str,
) -> None:
    with tempfile.TemporaryDirectory(prefix=f"ctrl-{name}-") as td:
        work = Path(td) / "lean"
        shutil.copytree(LEAN_DIR, work, symlinks=True)
        target = work / rel_file
        src = target.read_text()
        if old not in src:
            raise RuntimeError(f"[{name}] mutation anchor not found in {rel_file}")
        target.write_text(src.replace(old, new, 1))
        res = subprocess.run(
            cmd,
            cwd=work,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        if res.returncode == 0:
            raise RuntimeError(
                f"[{name}] NEGATIVE CONTROL FAILED: mutated code passed!\n{res.stdout}"
            )
        if expected_substr not in res.stdout:
            raise RuntimeError(
                f"[{name}] failed with unexpected error (expected {expected_substr!r}):\n{res.stdout}"
            )
        print(f"CONTROL PASS (rejected as expected): {name}")


# Name, crate, file below `crates`, original text, planted fault, and the test that must fail.
RUST_CONTROLS = [
    (
        "late-receipt-makes-a-holder",
        "policy-ffi",
        "../lean/PolicyCore/Revision5.lean",
        "input.expiry != c.expiry ||\n      c.endsAt ≤ input.elapsed then",
        "input.expiry != c.expiry then",
        "rev5::tests::a_nonce_is_pruned_by_an_accept_after_both_its_clocks_and_never_returns",
    ),
    (
        "removed-spend-accepted-again",
        "policy-ffi",
        "../lean/PolicyCore/Revision5.lean",
        "input.id == input.escape || s.removed input || ",
        "input.id == input.escape || ",
        "rev5::tests::a_commitment_that_a_wrong_clock_removed_stays_out_and_keeps_its_duress_bit",
    ),
    (
        "duress-alone-allocates-an-escape-history-slot",
        "policy-node",
        "policy-node/src/rev5/runtime.rs",
        "                Arc::make_mut(&mut state.escape_history).insert(\n"
        "                    command.escape.clone(),\n"
        "                    EscapeMaterial {\n"
        "                        spend: Arc::clone(&escape.spend),\n"
        "                        selected: false,\n"
        "                    },\n"
        "                );",
        "                if command.pin == 2 {\n"
        "                    Arc::make_mut(&mut state.escape_history).insert(\n"
        "                        command.escape.clone(),\n"
        "                        EscapeMaterial { spend: Arc::clone(&escape.spend), selected: false },\n"
        "                    );\n"
        "                }",
        "rev5::runtime::drills::both_pin_paths_retain_the_same_escape_material_slot",
    ),
    (
        "escape-view-reads-the-whole-pool",
        "policy-node",
        "policy-node/src/rev5/runtime/view.rs",
        "    let mut first = Reads::default();\n"
        "    first.fetch(rpc, keys.clone())?;\n"
        "    let evidence = evidence()?;",
        '    let read_pool = || rpc.call("getrawmempool", json!([false, true])).map_err(|e| e.to_string());\n'
        "    let sequence = read_pool()?[\"mempool_sequence\"].clone();\n"
        "    let mut first = Reads::default();\n"
        "    first.fetch(rpc, keys.clone())?;\n"
        "    let evidence = evidence()?;\n"
        '    if read_pool()?["mempool_sequence"] != sequence { return Err("pool moved".into()); }',
        "rev5::runtime::drills::unrelated_residents_and_arrivals_do_not_change_the_escape_view",
    ),
    (
        "replacement-treats-an-absent-parent-as-confirmed",
        "policy-node",
        "policy-node/src/rev5/runtime/view.rs",
        "if reads.0.get(&Query::Resident(txid.clone())) != Some(&Fact::Resident(true)) {",
        "if !reads.0.contains_key(&Query::Resident(txid.clone())) {",
        "rev5::runtime::drills::named_ancestry_reuses_the_diamond_and_proves_refresh_replacement",
    ),
    (
        "escape-view-uses-one-collection",
        "policy-node",
        "policy-node/src/rev5/runtime/view.rs",
        "    let mut first = Reads::default();\n"
        "    first.fetch(rpc, keys.clone())?;\n"
        "    let evidence = evidence()?;\n"
        "    let mut second = Reads::default();\n"
        "    second.fetch(rpc, keys)?;\n"
        "    let after = tip(rpc).map_err(|error| error.to_string())?;\n"
        "    if first != second || &after != before {",
        "    let evidence = evidence()?;\n"
        "    let mut second = Reads::default();\n"
        "    second.fetch(rpc, keys)?;\n"
        "    let after = tip(rpc).map_err(|error| error.to_string())?;\n"
        "    if &after != before {",
        "rev5::runtime::drills::changed_observations_or_authority_prevent_egress",
    ),
    (
        "escape-handoff-accepts-stale-view",
        "policy-node",
        "policy-node/src/rev5/runtime.rs",
        "if !view.matches(fresh) || !self.view_matches",
        "if false && !view.matches(fresh) || !self.view_matches",
        "rev5::runtime::drills::changed_observations_or_authority_prevent_egress",
    ),
    (
        "escape-export-keeps-the-pre-session-fee-class",
        "policy-node",
        "policy-node/src/rev5/runtime.rs",
        "&& below_rate(parent.fee, parent.vsize, rate)",
        "&& (true || below_rate(parent.fee, parent.vsize, rate))",
        "rev5::runtime::drills::escape_export_checks_the_exact_fee_after_operator_authentication",
    ),
    (
        "escape-permit-ignores-local-authority-generation",
        "policy-node",
        "policy-node/src/rev5/runtime.rs",
        "state.authority_epoch == view.pinned.epoch",
        "(state.authority_epoch == view.pinned.epoch || true)",
        "rev5::runtime::drills::changed_observations_or_authority_prevent_egress",
    ),
    (
        "escape-handoff-keeps-the-old-fee-class",
        "policy-node",
        "policy-node/src/rev5/runtime.rs",
        "below != below_rate(command.fee, vsize, rate)",
        "false && below != below_rate(command.fee, vsize, rate)",
        "rev5::runtime::drills::changed_observations_or_authority_prevent_egress",
    ),
    (
        "watchtower-ignores-parent-links",
        "policy-btc",
        "policy-btc/src/chain.rs",
        'if value["previousblockhash"].as_str() != parent',
        'if false && value["previousblockhash"].as_str() != parent',
        "scripted::the_watchtower_retries_the_same_range_after_either_parent_link_fails",
    ),
    (
        "watchtower-starts-at-genesis",
        "policy-btc",
        "policy-btc/src/chain.rs",
        "            None => self.start,",
        "            None => 0,",
        "scripted::the_watchtower_starts_near_the_tip_and_commits_each_pass",
    ),
    (
        "watchtower-skips-reset-lookback",
        "policy-btc",
        "policy-btc/src/chain.rs",
        "None if rewound || self.reset => self.start.min(tip.height.saturating_sub(PASS)),",
        "None if rewound || self.reset => self.start,",
        "scripted::the_watchtower_goes_back_to_the_fork",
    ),
    (
        "operator-accepts-a-framed-prefix",
        "policy-btc",
        "policy-btc/src/lib.rs",
        "        if self.operator_framing {\n            return read_operator_reply",
        "        if false && self.operator_framing {\n            return read_operator_reply",
        "tests::operator_replies_require_eof_and_plain_framing",
    ),
    (
        "returned-tip-accepts-the-abandoned-fork",
        "policy-btc",
        "policy-btc/src/chain.rs",
        '        if last == tip.height {\n            prove_active_end(backend, &blocks)?;\n        }\n'
        '        if !tip.active(backend)? {\n'
        '            return Err(bad("the captured tip was replaced"));\n        }\n'
        '        if last == tip.height {\n'
        '            if blocks.last().map(|block| &block.anchor) != Some(&tip) {\n'
        '                return Err(bad("the scanned range did not end at the captured tip"));\n'
        '            }\n        } else {\n            prove_active_end(backend, &blocks)?;\n        }',
        '        prove_active_end(backend, &blocks)?;\n'
        '        if !tip.active(backend)? {\n'
        '            return Err(bad("the captured tip was replaced"));\n        }',
        "scripted::a_returning_fork_is_discarded_below_the_captured_tip",
    ),
    (
        "captured-tip-hash-not-compared",
        "policy-btc",
        "policy-btc/src/chain.rs",
        '        if last == tip.height {\n            prove_active_end(backend, &blocks)?;\n        }\n'
        '        if !tip.active(backend)? {\n'
        '            return Err(bad("the captured tip was replaced"));\n        }\n'
        '        if last == tip.height {\n'
        '            if blocks.last().map(|block| &block.anchor) != Some(&tip) {\n'
        '                return Err(bad("the scanned range did not end at the captured tip"));\n'
        '            }\n        } else {\n            prove_active_end(backend, &blocks)?;\n        }',
        '        if !tip.active(backend)? {\n'
        '            return Err(bad("the captured tip was replaced"));\n        }\n'
        '        prove_active_end(backend, &blocks)?;',
        "scripted::a_returning_fork_is_discarded_at_the_captured_tip",
    ),
    (
        "scan-progress-blocks-the-walk",
        "policy-btc",
        "policy-btc/src/scan.rs",
        '            let status = backend.call_quick(method, params);\n'
        '            self.progress = Some((status, true));',
        '            let status = backend.quick(method, params);\n'
        '            self.observe(now, status, say);',
        "scripted::a_slow_progress_read_cannot_hold_up_the_walk",
    ),
    (
        "third-bracket-refuses-a-new-tip",
        "policy-btc",
        "policy-btc/src/inventory.rs",
        '                    inventory.anchor.height\n                ));\n            }',
        '                    inventory.anchor.height\n                ));\n'
        '                if *opened.get(hash).unwrap() == 3 {\n'
        '                    return Err(bad("the backend reported movement three times at one tip"));\n'
        '                }\n            }',
        "scripted::a_new_tip_after_the_third_bracket_earns_a_bracket",
    ),
    (
        "non-due-escape-gets-backend-work",
        "policy-node",
        "policy-node/src/rev5/runtime.rs",
        "                    due(id)\n",
        "                    !candidate.settled || due(id)\n",
        "rev5::runtime::drills::an_escape_that_is_not_due_cannot_delay_a_due_escape",
    ),
    (
        "claim-precedes-worker-start",
        "policy-node",
        "policy-node/src/rev5/runtime.rs",
        "    let workers = Workers::prepare(&manifest, local).map_err(|err| fail(143, err))?;",
        '    let _ = rustix::fs::fsetxattr(&generation, GENERATION, b"1", rustix::fs::XattrFlags::CREATE);\n'
        "    let workers = Workers::prepare(&manifest, local).map_err(|err| fail(143, err))?;",
        "rev5::runtime::drills::a_start_short_of_threads_can_be_repeated",
    ),
    (
        "lockdown-latch-not-published",
        "policy-node",
        "policy-node/src/rev5/runtime.rs",
        "            self.locked.store(true, Ordering::Release);",
        "            // Omit the published RAM latch.",
        "rev5::runtime::drills::lockdown_is_visible_before_its_attribute_is_written",
    ),
    (
        "failed-lockdown-attribute-poisons",
        "policy-node",
        "policy-node/src/rev5/runtime.rs",
        "            self.unstored = self.persist_latch().err();\n",
        "            if self.persist_latch().is_err() {\n"
        "                self.poison(command);\n"
        "            }\n",
        "rev5::runtime::drills::a_lockdown_whose_attribute_cannot_be_stored_still_sends_the_escape",
    ),
    (
        "lockdown-attribute-precedes-the-latch",
        "policy-node",
        "policy-node/src/rev5/runtime.rs",
        "            self.locked.store(true, Ordering::Release);\n"
        "            // `STO-4`",
        "            let _ = self.persist_latch();\n"
        "            self.locked.store(true, Ordering::Release);\n"
        "            // `STO-4`",
        "rev5::runtime::drills::lockdown_is_visible_before_its_attribute_is_written",
    ),
    (
        "due-escapes-retained-one-release-at-a-time",
        "policy-node",
        "policy-node/src/rev5/runtime.rs",
        '            if decision.locked_down {\n'
        '                // The core decides by holder quorum and by the Duress bit of every Carrier of the\n'
        '                // pair. Take all its due Escapes before this pass releases or settles one.\n'
        '                let materials = Arc::make_mut(&mut state.escape_history);\n'
        '                for (id, _) in &work {\n'
        '                    if let Some(material) = materials.get_mut(id) {\n'
        '                        material.selected = true;\n'
        '                    }\n'
        '                }\n'
        '            }\n'
        '            (decision.locked_down, work, observe)\n'
        '        };\n'
        '        let mut failure = None;\n'
        '        for (id, spend) in work {\n'
        '            // Lockdown ends the ordinary work at once, so that it holds up no Escape that is due.\n'
        '            if self.poisoned() || self.locked.load(Ordering::Acquire) != locked {\n'
        '                break;\n'
        '            }\n',
        '            (decision.locked_down, work, observe)\n'
        '        };\n'
        '        let mut failure = None;\n'
        '        for (id, spend) in work {\n'
        '            // Lockdown ends the ordinary work at once, so that it holds up no Escape that is due.\n'
        '            if self.poisoned() || self.locked.load(Ordering::Acquire) != locked {\n'
        '                break;\n'
        '            }\n'
        '            if let Some(slot) = Arc::make_mut(&mut self.state().escape_history).get_mut(&id) {\n'
        '                slot.selected = true;\n'
        '            }\n',
        "rev5::runtime::drills::one_failed_escape_does_not_end_the_release_pass",
    ),
    (
        "scan-with-a-deadline",
        "policy-btc",
        "policy-btc/src/lib.rs",
        "        if !quick {\n            stream.deadline = None;\n        }\n",
        "        let _ = quick;\n",
        "tests::one_deadline_covers_a_reply_that_drips",
    ),
    (
        "stalled-scan-abandoned",
        "policy-btc",
        "policy-btc/src/scan.rs",
        "        if !running {",
        "        if !running || !self.stalled {",
        "scripted::a_stall_is_reported_and_never_abandoned",
    ),
    (
        "scan-published-off-the-chain",
        "policy-btc",
        "policy-btc/src/chain.rs",
        "        let at = self.cache.as_ref().map(|cache| &cache.anchor);",
        "        if let Some(scan) = &inactive_scan { publish(self.sync(), Some(&Arc::new(scan.0.clone())), false); }\n"
        "        let at = self.cache.as_ref().map(|cache| &cache.anchor);",
        "scripted::a_scan_outside_the_disconnect_limit_is_discarded",
    ),
    (
        "finished-scan-forgets-the-repair-base",
        "policy-btc",
        "policy-btc/src/chain.rs",
        "let repair_base = self.repair_base.take().or_else(|| inactive_scan.take());",
        "let repair_base = inactive_scan.take().or_else(|| self.repair_base.take());",
        "scripted::a_second_inactive_scan_does_not_replace_the_held_repair_base",
    ),
    (
        "disconnect-visits-transactions-forward",
        "policy-btc",
        "policy-btc/src/chain.rs",
        'for tx in list(&value["tx"])?.iter().rev() {',
        'for tx in list(&value["tx"])? {',
        "scripted::the_cache_disconnects_by_hash_without_publishing_the_old_branch",
    ),
    (
        "disconnect-forgets-spent-coins",
        "policy-btc",
        "policy-btc/src/chain.rs",
        "cache.coins.insert(coin, amount);",
        "let _ = (coin, amount);",
        "scripted::the_cache_disconnects_by_hash_without_publishing_the_old_branch",
    ),
    (
        "stale-cache-called-ready",
        "policy-btc",
        "policy-btc/src/chain.rs",
        "                self.current = next.anchor == tip;",
        "                self.current = true;",
        "scripted::a_scan_of_hours_is_published_at_its_own_block_and_then_caught_up",
    ),
    (
        "verbose-block-read-whole",
        "policy-btc",
        "policy-btc/src/chain.rs",
        'backend.call_trimmed("getblock"',
        'backend.call("getblock"',
        "scripted::the_watchtower_starts_near_the_tip_and_commits_each_pass",
    ),
    (
        "missing-prevout-skipped",
        "policy-btc",
        "policy-btc/src/chain.rs",
        "if paid.ok_or_else(|| bad(\"block input lacks its previous output\"))? != script {",
        "if paid.unwrap_or_default() != script {",
        "scripted::the_watchtower_starts_near_the_tip_and_commits_each_pass",
    ),
    (
        "operator-skips-the-merkle-root",
        "policy-btc",
        "policy-btc/src/inventory.rs",
        "if block.hash != hash || !block.merkle {",
        "if block.hash != hash {",
        "scripted::the_operator_refuses_bad_blocks",
    ),
    (
        "broadcast-under-the-state-lock",
        "policy-node",
        "policy-node/src/rev5/runtime.rs",
        "if fenced.map(drop).is_some() &&",
        "if fenced.is_some() &&",
        "rev5::runtime::drills::a_silent_backend_holds_up_no_reader_and_no_request",
    ),
    (
        "no-deadline-driver",
        "policy-node",
        "policy-node/src/rev5/runtime.rs",
        '        ("deadline", Runtime::drive_deadline),\n',
        '        ("deadline", |_| ()),\n',
        "rev5::runtime::drills::a_silent_backend_holds_up_no_reader_and_no_request",
    ),
    (
        "refusal-printed-under-the-state-lock",
        "policy-node",
        "policy-node/src/rev5/runtime.rs",
        '*told = log::ERR.say(format!("the release of {id} was refused: {reason}"));',
        '*told = writeln!(std::io::stderr(), "the release of {id} was refused: {reason}").is_ok();',
        "rev5::runtime::drills::a_stalled_log_reader_stops_neither_lockdown_nor_the_escape",
    ),
    (
        "failed-accept-ends-the-guardian",
        "policy-node",
        "policy-node/src/rev5/runtime.rs",
        'trouble.wait("accepting a connection", &err);\n                continue;',
        "return Err(err.to_string());",
        "rev5::runtime::drills::a_failing_listener_ends_no_guardian",
    ),
    (
        "lost-escape-abandoned",
        "policy-node",
        "policy-node/src/rev5/runtime.rs",
        "                    due(id)\n",
        "                    !candidate.settled && due(id)\n",
        "rev5::runtime::drills::an_escape_that_the_network_loses_is_sent_again_inside_its_window",
    ),
    (
        "settlement-leaves-a-rival-spend-due",
        "policy-node",
        "policy-node/src/rev5/runtime.rs",
        "        self.defeat(state, &spent)?;\n",
        "        let _: BTreeMap<String, String> = spent;\n",
        "rev5::runtime::drills::a_hot_spend_that_the_network_loses_is_not_sent_again",
    ),
    (
        "replaced-refresh-reported-without-its-fee",
        "policy-node",
        "policy-node/src/rev5/runtime.rs",
        "            fee: old.spend.fee,\n",
        "            fee: 0,\n",
        "rev5::runtime::drills::named_ancestry_reuses_the_diamond_and_proves_refresh_replacement",
    ),
    (
        "marker-precedes-the-proof",
        "policy-btc",
        "policy-btc/src/wallet.rs",
        '        let proved = self.prove(backend, &address, &mut plan, say)?;\n',
        '        self.import(backend, &wallet.marker(&plan)?, None, say)?;\n'
        '        let proved = self.prove(backend, &address, &mut plan, say)?;\n',
        "scripted::wallet::an_interrupted_import_goes_on_from_what_the_wallet_holds",
    ),
    (
        "birthday-ignores-the-scanned-coins",
        "policy-btc",
        "policy-btc/src/wallet.rs",
        'spent.chain(seed.lowest).fold(height, u64::min)',
        'spent.fold(height, u64::min)',
        "scripted::wallet::an_interrupted_import_goes_on_from_what_the_wallet_holds",
    ),
    (
        "birthday-ignores-the-spent-coins",
        "policy-btc",
        "policy-btc/src/wallet.rs",
        'let spent = blocks.iter().filter_map(|block| block.oldest);',
        'let spent = blocks.iter().filter_map(|_| None);',
        "scripted::wallet::the_wallet_serves_only_a_history_proved_from_its_birthday",
    ),
    (
        "import-stops-at-the-first-tip",
        "policy-btc",
        "policy-btc/src/wallet.rs",
        '        loop {\n'
        '            let processed = self.wallet.processed(backend)?;\n'
        '            let first = match plan.proved.last() {\n'
        '                Some(done) if *done == processed',
        '        let processed = self.wallet.processed(backend)?;\n'
        '        loop {\n'
        '            let first = match plan.proved.last() {\n'
        '                Some(done) if done.height == processed.height',
        "scripted::wallet::the_wallet_serves_only_a_history_proved_from_its_birthday",
    ),
    (
        "short-history-range-counts",
        "policy-btc",
        "policy-btc/src/wallet.rs",
        'if !whole || !linked',
        'if !linked',
        "scripted::wallet::an_interrupted_import_goes_on_from_what_the_wallet_holds",
    ),
    (
        "inactive-marker-accepted",
        "policy-btc",
        "policy-btc/src/wallet.rs",
        'if marker.birthday <= birthday && marker.settled.active(backend)? {',
        'if marker.birthday <= birthday {',
        "scripted::wallet::a_replaced_settled_block_latches_a_repair_that_only_a_new_scan_starts",
    ),
    (
        "wallet-hides-the-coins-of-lost-spends",
        "policy-btc",
        "policy-btc/src/wallet.rs",
        'if row["category"] == "send" && row["confirmations"] == 0 {',
        'if false && row["category"] == "send" {',
        "scripted::wallet::the_wallet_serves_only_a_history_proved_from_its_birthday",
    ),
    (
        "repair-without-a-latch",
        "policy-btc",
        "policy-btc/src/wallet.rs",
        '            replace: true,\n',
        '            replace: false,\n',
        "scripted::wallet::a_replaced_settled_block_latches_a_repair_that_only_a_new_scan_starts",
    ),
    (
        "walk-moves-a-latched-cache",
        "policy-btc",
        "policy-btc/src/wallet.rs",
        "        self.shared().replace\n",
        "        false\n",
        "scripted::wallet::a_replaced_settled_block_latches_a_repair_that_only_a_new_scan_starts",
    ),
    (
        "repair-keeps-the-old-cache",
        "policy-btc",
        "policy-btc/src/chain.rs",
        '            _ if self.wallet.replacing() => true,\n',
        '',
        "scripted::wallet::a_new_guardian_repairs_the_wallet_that_an_earlier_one_left",
    ),
    (
        "walk-waits-for-the-wallet",
        "policy-btc",
        "policy-btc/src/chain.rs",
        "        if self.current || self.wallet.replacing() {\n",
        "        if self.current || asked || self.wallet.replacing() {\n",
        "scripted::wallet::a_wallet_that_does_not_answer_holds_up_no_walk_and_is_asked_ever_less_often",
    ),
    (
        "second-scan-beside-a-finished-one",
        "policy-btc",
        "policy-btc/src/chain.rs",
        "if self.wallet.wants_scan() && self.scanned.is_none() {",
        "if self.wallet.wants_scan() {",
        "scripted::wallet::a_replaced_settled_block_latches_a_repair_that_only_a_new_scan_starts",
    ),
    (
        "skipped-blocks-behind-the-descriptor-time",
        "policy-btc",
        "policy-btc/src/wallet.rs",
        "is_none_or(|time| time + GRACE < since)",
        "is_none_or(|_| since == u64::MAX)",
        "scripted::wallet::an_interrupted_import_goes_on_from_what_the_wallet_holds",
    ),
]


def run_rust_controls() -> None:
    metadata = subprocess.check_output(
        ["cargo", "metadata", "--locked", "--no-deps", "--format-version", "1"], cwd=ROOT
    )
    build = Path(json.loads(metadata)["target_directory"]) / "controls"
    crates = sorted({row[1] for row in RUST_CONTROLS})
    with ThreadPoolExecutor() as pool:
        for passed in pool.map(lambda crate: plant_faults(crate, build / crate), crates):
            print("\n".join(passed))


def plant_faults(crate: str, build: Path) -> list[str]:
    """Plant each fault of one crate in a copy of them all. The copy shares the Lean build, unless
    its faults are in the Lean core that the crate links. Its build folder is its own, so that no
    faulty program can pass for a real one, and its files are new to it."""
    env = os.environ | {"CARGO_TARGET_DIR": str(build)}
    passed = []
    with tempfile.TemporaryDirectory(prefix=f"ctrl-{crate}-") as td:
        work = Path(td)
        shutil.copytree(ROOT / "crates", work / "crates", copy_function=shutil.copy)
        for name in ("Cargo.toml", "Cargo.lock"):
            shutil.copy(ROOT / name, work / name)
        if crate == "policy-ffi":
            shutil.copytree(LEAN_DIR, work / "lean", symlinks=True)
        else:
            (work / "lean").symlink_to(LEAN_DIR)
        for name, _, rel_file, old, new, test in (row for row in RUST_CONTROLS if row[1] == crate):
            target = work / "crates" / rel_file
            src = target.read_text()
            if src.count(old) != 1:
                raise RuntimeError(f"[{name}] mutation anchor is not unique in {rel_file}")
            target.write_text(src.replace(old, new))
            res = subprocess.run(
                ["cargo", "test", "--locked", "-p", crate, "--lib", "--", "--exact", test],
                cwd=work,
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
            )
            target.write_text(src)
            if res.returncode == 0 or f"test {test} ... FAILED" not in res.stdout:
                raise RuntimeError(f"[{name}] NEGATIVE CONTROL FAILED:\n{res.stdout}")
            passed.append(f"CONTROL PASS (rejected as expected): {name}")
    return passed


def main() -> int:
    controls = [
        (
            "flat-dust-floor",
            "PolicyCore/Machine.lean",
            "BtcCodec.aboveDust relay o && allAboveDust relay rest",
            "decide (330 ≤ o.amount) && allAboveDust relay rest",
            ["lake", "build", "PolicyProofs.CodecProofs"],
            "CodecProofs",
        ),
        (
            "reorg-budget-amplification",
            "PolicyCore/Machine.lean",
            "let keep := c.exposed || c.isActive windowSecs now || !evicted.contains c.txid",
            "let keep := c.exposed || !evicted.contains c.txid",
            ["lake", "build", "PolicyProofs.SafetyProofs"],
            "SafetyProofs",
        ),
        (
            "silence-armed-leak",
            "PolicyCore/Machine.lean",
            "            statusTag := 0\n            emittedSignatures := 0\n            pendingCount := st\x27.pending.length",
            "            statusTag := if armed\x27 then 2 else 0\n            emittedSignatures := 0\n            pendingCount := st\x27.pending.length",
            ["lake", "build", "PolicyProofs.SilenceProofs"],
            "SilenceProofs",
        ),
        (
            "spn26-dust-before-fee",
            "PolicyCore/Machine.lean",
            "  else if st.policy.maxFeeSats < fee then\n    mkRefusal .feeCapExceeded",
            "  else if !allAboveDust st.policy.dustRelayFee outputs then\n    mkRefusal .dustOutput\n  else if st.policy.maxFeeSats < fee then\n    mkRefusal .feeCapExceeded",
            ["lake", "build", "PolicyProofs.SafetyProofs"],
            "SafetyProofs",
        ),
        (
            "carrier-variable-length",
            "PolicyCore/Federation.lean",
            "  padCarrierBytes header",
            "  header",
            ["lake", "build", "PolicyProofs.FederationProofs"],
            "FederationProofs",
        ),
        (
            "recovery-csv-bypass",
            "PolicyCore/Federation.lean",
            "  decide (disableBit = 0) && decide (typeBit = 0) && decide (csvBlocks ≤ masked)",
            "  decide (typeBit = 0) && decide (csvBlocks ≤ masked)",
            ["lake", "build", "PolicyProofs.FederationProofs"],
            "FederationProofs",
        ),
        (
            "quorum-accepts-zero",
            "PolicyCore/Provenance.lean",
            "  decide (threshold ≤ (matchingGuardianIds known txid sighash rs).length)",
            "  true",
            ["lake", "build", "PolicyProofs.ProvenanceProofs"],
            "ProvenanceProofs",
        ),
        (
            "window-cap-bypass",
            "PolicyCore/Machine.lean",
            "    else if txClass == .hot && st.policy.hotMaxWindow < activeHotSpend st.policy.hotWindowSecs now st.hotLedger + hotCharge then",
            "    else if false then",
            ["lake", "build", "PolicyProofs.ProvenanceProofs"],
            "SafetyProofs",
        ),
        (
            "ceremony-zero-threshold",
            "PolicyCore/Ceremony.lean",
            "  decide (1 ≤ c.threshold) &&",
            "  true &&",
            ["lake", "build", "PolicyProofs.CeremonyProofs"],
            "CeremonyProofs",
        ),
        (
            "poison-clears-on-tick",
            "PolicyCore/Machine.lean",
            "  if st.poisoned then\n    { state := st",
            "  if st.poisoned then\n    { state := { st with poisoned := false }",
            ["lake", "build", "PolicyProofs.TraceProofs"],
            "SafetyProofs",
        ),
        (
            "carrier-clears-armed",
            "PolicyCore/Federation.lean",
            "    | .heartbeat => st",
            "    | .heartbeat => { st with armed := false }",
            ["lake", "build", "PolicyProofs.FedTraceProofs"],
            "FederationProofs",
        ),
        (
            "quorum-ignores-threshold",
            "PolicyCore/Federation.lean",
            "  decide (threshold ≤ countHotAuthNodes effss)",
            "  decide (0 ≤ countHotAuthNodes effss)",
            ["lake", "build", "PolicyProofs.FedTraceProofs"],
            "FederationProofs",
        ),
        (
            "policy-refusal-relayed",
            "PolicyCore/Revision5.lean",
            "  else gate.stages || gate == .horizon",
            "  else true",
            ["lake", "build", "PolicyProofs.Revision5Proofs"],
            "Revision5Proofs",
        ),
        (
            "settlement-ends-an-escape",
            "PolicyCore/Revision5.lean",
            "    if escape then s.locked",
            "    if escape then !c.settled && s.locked",
            ["lake", "build", "PolicyProofs.Revision5Proofs"],
            "Revision5Proofs",
        ),
        (
            "journal-refuses-a-second-authorization",
            "PolicyCore/Revision5.lean",
            '  if !input.resident.all (c.replaces input.fee) then return reject "replacement"\n'
            '  return (s, s.observe',
            '  if !input.resident.all (c.replaces input.fee) then return reject "replacement"\n'
            '  if s.consumed.any (fun row => c.coins.contains row.nonce) then return reject "equivocation"\n'
            '  return ({ s with consumed := c.coins.map (⟨·, 2 ^ 63, 0⟩) ++ s.consumed }, s.observe',
            ["lake", "build", "PolicyProofs.Revision5Proofs"],
            "Revision5Proofs",
        ),
        (
            "equal-fee-refresh-replaces",
            "PolicyCore/Revision5.lean",
            "old.coins == c.coins && old.fee < fee",
            "old.coins == c.coins && old.fee ≤ fee",
            ["lake", "build", "PolicyProofs.Revision5Proofs"],
            "Revision5Proofs",
        ),
        (
            "wall-step-frees-a-hot-charge",
            "PolicyCore/Revision5.lean",
            "  input.elapsed ≤ c.reservedAt + 1000 * window || input.now ≤ c.expiry",
            "  input.now ≤ c.expiry",
            ["lake", "build", "PolicyProofs.Revision5Proofs"],
            "Revision5Proofs",
        ),
        (
            "exposed-charge-refunded",
            "PolicyCore/Revision5.lean",
            "  !r.exposed && r.expiry < raw &&",
            "  r.expiry < raw &&",
            ["lake", "build", "PolicyProofs.Revision5Proofs"],
            "Revision5Proofs",
        ),
        (
            "escape-row-dies-with-its-commitment",
            "PolicyCore/Revision5.lean",
            "  now ≤ c.expiry || (!c.refresh && c.opened &&",
            "  now ≤ c.expiry && (!c.refresh || c.opened ||",
            ["lake", "build", "PolicyProofs.Revision5Proofs"],
            "Revision5Proofs",
        ),
        (
            "later-decisions-keep-an-opened-row",
            "PolicyCore/Revision5.lean",
            "    now ≤ c.decidedAt + s.config.duressDelay",
            "    now ≤ max s.deadline c.decidedAt + s.config.duressDelay",
            ["lake", "build", "PolicyProofs.Revision5Proofs"],
            "Revision5Proofs",
        ),
        (
            "clock-spike-lasts",
            "PolicyCore/Revision5.lean",
            "  let now := max s.highWater raw\n",
            "  let now := max s.wall raw\n",
            ["lake", "build", "PolicyProofs.Revision5Proofs"],
            "Revision5Proofs",
        ),
        (
            "pruned-nonce-leaves-no-high-water",
            "PolicyCore/Revision5.lean",
            "(fun water row => max water row.expiry) s.highWater",
            "(fun water _ => water) s.highWater",
            ["lake", "build", "PolicyProofs.Revision5Proofs"],
            "Revision5Proofs",
        ),
        (
            "escape-leaves-before-its-window",
            "PolicyCore/Revision5.lean",
            "c.duress && s.armed && s.deadline ≤ s.wall\n",
            "c.duress && s.armed\n",
            ["lake", "build", "PolicyProofs.Revision5Proofs"],
            "Revision5Proofs",
        ),
        (
            "cutoff-forgets-the-ratchet",
            "PolicyCore/Revision5.lean",
            "def State.latest (s : State) : Nat := max s.ratchet s.wall\n",
            "def State.latest (s : State) : Nat := s.wall\n",
            ["lake", "build", "PolicyProofs.Revision5Proofs"],
            "Revision5Proofs",
        ),
        (
            "channel-reads-the-policy-clock",
            "PolicyCore/Revision5.lean",
            "  let now := max s.channelWater input.now\n",
            "  let now := max s.wall input.now\n",
            ["lake", "build", "PolicyProofs.Revision5Proofs"],
            "Revision5Proofs",
        ),
        (
            "freeze-clears-armed",
            "PolicyCore/EscapeFreeze.lean",
            "    let armed' := st.armed || isDuress",
            "    let armed' := isDuress",
            ["lake", "build", "PolicyProofs.EscapeFreezeProofs"],
            "EscapeFreezeProofs",
        ),
        (
            "escape-skips-dest-check",
            "PolicyCore/EscapeFreeze.lean",
            "  else if outs.isEmpty || !outputsAllowed dp .escape outs then",
            "  else if outs.isEmpty then",
            ["lake", "build", "PolicyProofs.EscapeFreezeProofs"],
            "EscapeFreezeProofs",
        ),
        (
            "freeze-refunds-ledger",
            "PolicyCore/EscapeFreeze.lean",
            "    let st' := { st with pending := pending', armed := armed', cutoffAt := cutoff' }",
            "    let st' := { st with pending := pending', armed := armed', cutoffAt := cutoff', hotLedger := [] }",
            ["lake", "build", "PolicyProofs.FreezeEscapeTraceProofs"],
            "EscapeFreezeProofs",
        ),
        (
            "escape-unlocks-state",
            "PolicyCore/EscapeFreeze.lean",
            "    { state := st\n      obs :=\n        { accepted := true",
            "    { state := { st with lockedDown := false }\n      obs :=\n        { accepted := true",
            ["lake", "build", "PolicyProofs.FreezeEscapeTraceProofs"],
            "FreezeEscapeTraceProofs",
        ),
        (
            "equivocation-overwrites-sighash",
            "PolicyCore/Equivocation.lean",
            "      else (false, log)",
            "      else (true, (txid, sighash) :: log)",
            ["lake", "build", "PolicyProofs.EquivocationProofs"],
            "EquivocationProofs",
        ),
        (
            "equivocation-drops-log",
            "PolicyCore/Equivocation.lean",
            "      if prev == sighash then (true, log)",
            "      if prev == sighash then (true, [])",
            ["lake", "build", "PolicyProofs.EquivocationProofs"],
            "EquivocationProofs",
        ),
        (
            "sorry-axiom-plant",
            "PolicyProofs/SafetyProofs.lean",
            "  cases a with\n  | signRequest txid txClass outputs fee verdict now =>\n      by_cases hp : st.poisoned = true <;> simp [step, stepSign, hp, hl]",
            "  sorry\n/-",
            ["bash", "-c", "lake build PolicyProofs PolicyAudit && lake exe policy-audit"],
            "forbidden axiom",
        ),
    ]
    # Note: for sorry-axiom-plant, close the block comment cleanly inside SafetyProofs.lean
    for name, rel_file, old, new, cmd, expected in controls:
        if name == "sorry-axiom-plant":
            old = (
                "theorem law2_lockdown_irreversible (st : NodeState) (a : Action) (hl : st.lockedDown = true) :\n"
                "    (step st a).state.lockedDown = true := by\n"
                "  cases a with\n"
                "  | signRequest txid txClass outputs fee verdict now =>\n"
                "      by_cases hp : st.poisoned = true <;> simp [step, stepSign, hp, hl]\n"
                "  | tick now =>\n"
                "      by_cases hp : st.poisoned = true <;> simp [step, stepTick, hp, hl]\n"
                "  | chainReorg newHeight evicted now =>\n"
                "      by_cases hp : st.poisoned = true <;> simp [step, stepReorg, hp, hl]\n"
                "  | poison =>\n"
                "      simp [step, stepPoison]"
            )
            new = (
                "theorem law2_lockdown_irreversible (st : NodeState) (a : Action) (hl : st.lockedDown = true) :\n"
                "    (step st a).state.lockedDown = true := by\n"
                "  sorry"
            )
        run_control(name, rel_file, old, new, cmd, expected)
    run_rust_controls()
    print(f"All {len(controls) + len(RUST_CONTROLS)} planted negative controls passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
