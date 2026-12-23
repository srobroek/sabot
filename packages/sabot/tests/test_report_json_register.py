"""not_executed_register: every gap kind it can list, pinned from a fixed input.

The register is what keeps a scanner that never ran from reading as a clean result, so the
test fixes the exact kinds, order and wording each input shape produces.
"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

SCRIPT = (Path(__file__).resolve().parents[1] / ".apm" / "skills" / "sabotage" / "scripts"
          / "report-json.py")
spec = importlib.util.spec_from_file_location("report_json_register", SCRIPT)
assert spec is not None and spec.loader is not None
report_json = importlib.util.module_from_spec(spec)
spec.loader.exec_module(report_json)

FINDINGS = [
    {"id": "f1", "surface": "s-a", "locus": "a.rs:1", "not_executed_reason": "  scanner crashed  "},
    {"id": "f2", "surface": "s-a", "locus": "a.rs:2", "control_passed": False,
     "not_executed_reason": "   "},
    {"id": "f3", "surface": "s-a", "locus": "a.rs:3", "repro_cmd": "cargo run", "repro_rc": None,
     "tier": "REFUTED", "status": "open"},
    {"id": "f4", "surface": "s-b", "locus": "b.py:4", "repro": " ./x ", "repro_rc": 0,
     "tier": "REFUTED", "status": "closed"},
    {"id": "f5", "surface": "s-a", "locus": "a.rs:5", "repro": "   ", "tier": "CONFIRMED"},
    {"id": "f6", "surface": "s-a", "locus": "a.rs:6",
     "title": "clippy obtains zero lint findings, and rustfmt plus cargo-nextest are absent",
     "root_cause": "nothing more"},
    {"id": "f7", "surface": "s-a", "locus": "a.rs:7", "title": "Fmt is clean. clippy ran"},
    {"id": "f8", "surface": "s-c", "locus": "c.rs:8", "title": "clippy found zero issues"},
    {"id": "f9", "surface": "s-a", "locus": "a.rs:9", "title": None, "root_cause": None},
]
COVERAGE = [
    {"id": "c1", "surface": "s-a", "scanners_skipped": ["clippy", {"tool": " Rustfmt "}, {"tool": 3}, ""],
     "scanners_run": ["semgrep"], "harnesses_run": 2, "harnesses_total": 5,
     "entry_points_executed": 1, "entry_points_total": 4},
    {"id": "c2", "surface": "s-b", "scanners_skipped": 9, "scanners_run": 7,
     "harnesses_run": 5, "harnesses_total": 5, "entry_points_total": 3},
    {"id": "c3", "surface": "s-d", "scanners_skipped": "a,b", "scanners_run": "x",
     "harnesses_run": "2", "harnesses_total": 3, "entry_points_executed": 3, "entry_points_total": 3},
    {"id": "c4", "surface": "s-e", "scanners_skipped": None, "scanners_run": None,
     "entry_points_executed": 0, "entry_points_total": 0},
    {"id": "c5", "surface": "s-f", "scanners_skipped": 1.5, "scanners_run": 2.5,
     "entry_points_total": "many"},
    {"id": "c6", "surface": None, "scanners_skipped": ["clippy"]},
]
SURFACES = [{"id": "n1", "surface": "s-a"}, {"id": "n2", "surface": "s-z"}, {"id": "n3", "surface": None},
            {"id": "n4"}, {"id": "n5", "surface": "s-b"}]
HARNESSES = [
    {"id": "h1", "surface": "s-a", "entry_point": "main", "status": "in_progress"},
    {"id": "h2", "surface": "s-a", "entry_point": "run", "state": "broken"},
    {"id": "h3", "surface": "s-a", "entry_point": "run2", "state": "invalid", "supersedes": "h2"},
    {"id": "h4", "surface": "s-b", "entry_point": "x", "state": "budget_exhausted", "status": "closed"},
    {"id": "h5", "surface": "s-b", "entry_point": "y", "state": "invalid"},
    {"id": "h6", "surface": "s-b", "entry_point": "z", "state": "reported"},
]


def register(findings=(), coverage=(), surfaces=(), harnesses=()):
    return report_json.not_executed_register(list(findings), list(coverage), list(surfaces), harnesses)


def kinds(rows):
    return [(r["kind"], r["id"], r["surface"]) for r in rows]


def test_full_register_lists_every_kind_in_sorted_order():
    rows = register(FINDINGS, COVERAGE, SURFACES, HARNESSES)
    assert json.dumps(rows, indent=1, sort_keys=True) == json.dumps(EXPECTED, indent=1, sort_keys=True)
    assert [(r["kind"], str(r["surface"]), str(r["id"])) for r in rows] == sorted(
        (r["kind"], str(r["surface"]), str(r["id"])) for r in rows)


def test_empty_inputs_give_an_empty_register():
    assert register() == []
    assert register(harnesses=()) == []


def test_placeholder_reason_is_stripped_and_blank_reason_falls_through_to_the_control():
    rows = register(FINDINGS[:2])
    assert [(r["kind"], r["reason"][:20]) for r in rows] == [
        ("control-failed", "the benign control d"), ("finding-placeholder", "scanner crashed")]


def test_repro_needs_a_nonblank_command_and_a_missing_exit_code():
    rows = register(FINDINGS[2:5])
    assert kinds(rows) == [("refuted-finding-left-open", "f3", "s-a"), ("repro-without-an-exit-code", "f3", "s-a")]


def test_wisps_and_harness_states():
    rows = register(harnesses=HARNESSES)
    assert kinds(rows) == [
        ("broken-harness-with-no-re-author-route", "h3", "s-a"),
        ("broken-harness-with-no-re-author-route", "h5", "s-b"),
        ("harness-stopped-on-the-clock", "h4", "s-b"),
        ("wisp-left-claimed", "h1", "s-a"),
    ]
    assert [r["locus"] for r in rows] == ["run2", "y", "x", "main"]


def test_count_or_string_scanner_fields_are_registered_not_iterated():
    rows = register(coverage=COVERAGE[1:3] + COVERAGE[4:5])
    assert [(r["kind"], r["id"]) for r in rows] == [
        ("entry-point-ratio-not-stamped", "c2"), ("entry-point-ratio-not-stamped", "c5"),
        ("scanner-run-list-not-stamped", "c2"), ("scanner-run-list-not-stamped", "c3"),
        ("scanner-run-list-not-stamped", "c5"), ("scanner-skip-list-not-stamped", "c2"),
        ("scanner-skip-list-not-stamped", "c3"), ("scanner-skip-list-not-stamped", "c5"),
    ]


def test_clean_claim_is_matched_per_clause_and_only_on_the_same_surface():
    rows = register(FINDINGS[5:8], COVERAGE[:1])
    assert [(r["kind"], r["id"]) for r in rows if r["kind"].startswith("clean")] == [
        ("clean-claimed-for-a-skipped-scanner", "f6")]


EXPECTED = [
 {
  "kind": "broken-harness-with-no-re-author-route",
  "id": "h3",
  "surface": "s-a",
  "locus": "run2",
  "reason": "this harness is invalid and no wisp supersedes it, so its entry point is UNTESTED with no route back. File the re-author wisp the gremlin brief prescribes; a harness that reports itself broken closes nothing on its own"
 },
 {
  "kind": "broken-harness-with-no-re-author-route",
  "id": "h5",
  "surface": "s-b",
  "locus": "y",
  "reason": "this harness is invalid and no wisp supersedes it, so its entry point is UNTESTED with no route back. File the re-author wisp the gremlin brief prescribes; a harness that reports itself broken closes nothing on its own"
 },
 {
  "kind": "clean-claimed-for-a-skipped-scanner",
  "id": "f6",
  "surface": "s-a",
  "locus": "a.rs:6",
  "reason": "this finding asserts clippy found nothing, while coverage wisp c1 records clippy as SKIPPED on the same surface. A tool that did not run cannot have produced a clean result, so one of the two is wrong and neither may be reported as coverage"
 },
 {
  "kind": "control-failed",
  "id": "f2",
  "surface": "s-a",
  "locus": "a.rs:2",
  "reason": "the benign control did not pass, so this locus is UNTESTED and the finding cannot be trusted either way"
 },
 {
  "kind": "entry-point-ratio-not-stamped",
  "id": "c6",
  "surface": None,
  "locus": None,
  "reason": "this coverage record carries no entry_points_total, so what fraction of the surface was reached is unknown. A harness ratio measures the harnesses; stamp the count, or stamp 0 with the mechanism when counting is blocked"
 },
 {
  "kind": "entry-point-ratio-not-stamped",
  "id": "c2",
  "surface": "s-b",
  "locus": None,
  "reason": "this coverage record counts 3 entry point(s) and does not say how many were reached, which reads identically to having reached all of them"
 },
 {
  "kind": "entry-point-ratio-not-stamped",
  "id": "c5",
  "surface": "s-f",
  "locus": None,
  "reason": "this coverage record carries no entry_points_total, so what fraction of the surface was reached is unknown. A harness ratio measures the harnesses; stamp the count, or stamp 0 with the mechanism when counting is blocked"
 },
 {
  "kind": "entry-points-unexecuted",
  "id": "c1",
  "surface": "s-a",
  "locus": None,
  "reason": "3 of 4 entry point(s) on this surface were never executed, whatever the harness count says"
 },
 {
  "kind": "finding-placeholder",
  "id": "f1",
  "surface": "s-a",
  "locus": "a.rs:1",
  "reason": "scanner crashed"
 },
 {
  "kind": "harness-stopped-on-the-clock",
  "id": "h4",
  "surface": "s-b",
  "locus": "x",
  "reason": "this harness hit its wall-clock cap with coverage still climbing, so its entry point is PARTIALLY tested and more budget would test it further. State the remaining budget it asked for; a harness stopped by the clock is not a harness that found nothing"
 },
 {
  "kind": "harnesses-unrun",
  "id": "c1",
  "surface": "s-a",
  "locus": None,
  "reason": "3 of 5 authored harness(es) never executed"
 },
 {
  "kind": "no-coverage-record",
  "id": "n2",
  "surface": "s-z",
  "locus": None,
  "reason": "the surface node filed no sab-coverage record, so nothing states what ran on it. Absence of a record is not coverage."
 },
 {
  "kind": "refuted-finding-left-open",
  "id": "f3",
  "surface": "s-a",
  "locus": "a.rs:3",
  "reason": "this finding is REFUTED and still open, so it reads as outstanding work in every backlog query. Close it with reason `refuted`, keeping the wisp and its refutation, which is what the no-delete rule requires"
 },
 {
  "kind": "repro-without-an-exit-code",
  "id": "f3",
  "surface": "s-a",
  "locus": "a.rs:3",
  "reason": "a reproduce command is recorded with no expected exit code, so running it produces a number with nothing to compare against. The harden route decides FIXED against NOT FIXED by quoting the rc before and after, and cannot run at all without it"
 },
 {
  "kind": "scanner-run-list-not-stamped",
  "id": "c2",
  "surface": "s-b",
  "locus": None,
  "reason": "scanners_run is 7, not a list of scanner names, so this record claims coverage without naming a single tool that produced it and no finding's source can be checked against it"
 },
 {
  "kind": "scanner-run-list-not-stamped",
  "id": "c3",
  "surface": "s-d",
  "locus": None,
  "reason": "scanners_run is 'x', not a list of scanner names, so this record claims coverage without naming a single tool that produced it and no finding's source can be checked against it"
 },
 {
  "kind": "scanner-run-list-not-stamped",
  "id": "c5",
  "surface": "s-f",
  "locus": None,
  "reason": "scanners_run is 2.5, not a list of scanner names, so this record claims coverage without naming a single tool that produced it and no finding's source can be checked against it"
 },
 {
  "kind": "scanner-skip-list-not-stamped",
  "id": "c2",
  "surface": "s-b",
  "locus": None,
  "reason": "scanners_skipped is 9, not a list of scanner names, so no skipped scanner can be named and no invariant traced to the tool that went unrun"
 },
 {
  "kind": "scanner-skip-list-not-stamped",
  "id": "c3",
  "surface": "s-d",
  "locus": None,
  "reason": "scanners_skipped is 'a,b', not a list of scanner names, so no skipped scanner can be named and no invariant traced to the tool that went unrun"
 },
 {
  "kind": "scanner-skip-list-not-stamped",
  "id": "c5",
  "surface": "s-f",
  "locus": None,
  "reason": "scanners_skipped is 1.5, not a list of scanner names, so no skipped scanner can be named and no invariant traced to the tool that went unrun"
 },
 {
  "kind": "scanner-skipped",
  "id": "c6",
  "surface": None,
  "locus": None,
  "reason": "clippy"
 },
 {
  "kind": "scanner-skipped",
  "id": "c1",
  "surface": "s-a",
  "locus": None,
  "reason": "clippy"
 },
 {
  "kind": "scanner-skipped",
  "id": "c1",
  "surface": "s-a",
  "locus": None,
  "reason": "{'tool': ' Rustfmt '}"
 },
 {
  "kind": "scanner-skipped",
  "id": "c1",
  "surface": "s-a",
  "locus": None,
  "reason": "{'tool': 3}"
 },
 {
  "kind": "scanner-skipped",
  "id": "c1",
  "surface": "s-a",
  "locus": None,
  "reason": ""
 },
 {
  "kind": "wisp-left-claimed",
  "id": "h1",
  "surface": "s-a",
  "locus": "main",
  "reason": "this wisp is still in_progress at report time, so a resumed run reads it as in-flight and the gremlin's open-status discovery query will not find it. Release a claim back to open with the state stamped once the harness has run"
 }
]
