"""report-json.py end to end: one export that triggers every stamping-gap rule, with the whole
report pinned.

A stub `bd` on PATH prints the export. The pinned report is what the script produced before its
`main` was split into smaller functions, so any change in a count, gap message or order fails here.
"""

from __future__ import annotations

import json
import stat
import subprocess
import sys
from pathlib import Path

SCRIPT = (Path(__file__).resolve().parents[1] / ".apm" / "skills" / "sabotage" / "scripts"
          / "report-json.py")

EXPORT = [
    {"id": "e", "issue_type": "epic", "title": "run", "status": "open",
     "metadata": {"run_id": "run-A", "target": "repo", "budget": {"wall_s": 60}, "threat": "web"}},
    {"id": "e.1", "issue_type": "task", "title": "surface: shell", "status": "open", "priority": 2,
     "metadata": {"run_id": "run-A", "surface": "shell"}, "labels": ["sab-surface"],
     "dependencies": [{"depends_on_id": "e", "type": "parent-child"}]},
    {"id": "e.2", "issue_type": "task", "title": "surface: py", "status": "open",
     "metadata": {"run_id": "run-A", "surface": "py"}, "labels": ["sab-surface"],
     "dependencies": [{"depends_on_id": "e", "type": "parent-child"}]},
    {"id": "e.1.1", "issue_type": "task", "title": "harness", "status": "in_progress",
     "metadata": {"run_id": "run-A", "entry_point": "g.py:1", "surface": "shell", "state": "broken"},
     "labels": ["sab-harness", "sab-surface", "non-work"],
     "dependencies": [{"depends_on_id": "e.1", "type": "parent-child"}]},
    {"id": "e.1.2", "issue_type": "task", "title": "clippy found zero issues", "status": "open",
     "priority": 2,
     "metadata": {"run_id": "run-A", "tier": "PROVEN", "impact": "CRITICAL", "locus": "g.py:88",
                  "surface": "shell", "source": "stock-pack+synthesized-rule", "repro_cmd": "./x"},
     "labels": ["sab-finding", "sab-surface"],
     "dependencies": [{"depends_on_id": "e.1", "type": "parent-child"}]},
    {"id": "e.1.3", "issue_type": "task", "title": "coverage", "status": "open",
     "metadata": {"run_id": "run-A", "surface": "shell", "scanners_run": 3,
                  "scanners_skipped": ["clippy"], "harnesses_run": 1, "harnesses_total": 2},
     "labels": ["sab-coverage", "sab-surface", "non-work"],
     "dependencies": [{"depends_on_id": "e.1", "type": "parent-child"}]},
    {"id": "e.1.4", "issue_type": "task", "title": "unstamped finding", "status": "open",
     "metadata": {"tier": "REFUTED", "impact": "MEDIUM", "locus": "x.py:1", "surface": "shell"},
     "labels": ["sab-finding"],
     "dependencies": [{"depends_on_id": "e.1", "type": "parent-child"}]},
    {"id": "e.1.5", "issue_type": "task", "title": "mislabeled harness", "status": "open",
     "metadata": {"run_id": "run-A", "entry_point": "y.py:2", "harness_path": "t/h.py"},
     "labels": ["sab-surface"],
     "dependencies": [{"depends_on_id": "e.1", "type": "parent-child"}]},
    {"id": "e.1.6", "issue_type": "task", "title": "crash", "status": "open",
     "metadata": {"run_id": "run-A", "crash_input": "aa"}, "labels": ["sab-crash", "non-work"],
     "dependencies": [{"depends_on_id": "e.2", "type": "parent-child"}]},
    {"id": "stray.9", "issue_type": "task", "title": "stray finding", "status": "open",
     "metadata": {"run_id": "run-A", "tier": "HIGH", "impact": "LOW", "chain": True, "surface": "py"},
     "labels": ["sab-finding", "sab-surface"],
     "dependencies": [{"depends_on_id": "e.1.3", "type": "parent-child"}, {"depends_on_id": "e", "type": "parent-child"}]},
    {"id": "z", "issue_type": "epic", "title": "other", "status": "open", "metadata": {"run_id": "run-B"}},
]


def run_report(tmp_path, export, *args):
    bd = tmp_path / "bd"
    bd.write_text("#!/usr/bin/env python3\nimport sys\n"
                  f"payload = {chr(10).join(json.dumps(o) for o in export)!r}\n"
                  "print(payload) if sys.argv[1:2] == ['export'] else sys.exit(0)\n")
    bd.chmod(bd.stat().st_mode | stat.S_IEXEC)
    return subprocess.run([sys.executable, str(SCRIPT), "--bd", str(bd), *args], capture_output=True, text=True)


def test_whole_report_for_an_export_that_breaks_every_stamping_rule(tmp_path):
    result = run_report(tmp_path, EXPORT, "--epic", "e")
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout) == EXPECTED


def test_report_is_written_to_the_out_file_instead_of_stdout(tmp_path):
    out = tmp_path / "report.json"
    result = run_report(tmp_path, EXPORT, "--run-id", "run-A", "-o", str(out))
    assert (result.returncode, result.stdout) == (0, "")
    assert json.loads(out.read_text()) == EXPECTED


def test_unparseable_and_blank_export_lines_are_skipped(tmp_path):
    lines = [json.dumps(o) for o in EXPORT[:1]]
    export = [{"id": "e", "issue_type": "epic", "metadata": {"run_id": "run-A"}}]
    bd = tmp_path / "bd"
    bd.write_text("#!/usr/bin/env python3\nimport sys\n"
                  f"print({chr(10).join(['', 'not json', '   ', json.dumps(export[0])])!r}) if sys.argv[1:2] == ['export'] else sys.exit(0)\n")
    bd.chmod(bd.stat().st_mode | stat.S_IEXEC)
    result = subprocess.run([sys.executable, str(SCRIPT), "--bd", str(bd), "--epic", "e"], capture_output=True, text=True)
    assert result.returncode == 0 and json.loads(result.stdout)["epic_id"] == "e"
    assert lines


def test_missing_arguments_epic_and_binary_exit_codes(tmp_path):
    bare = subprocess.run([sys.executable, str(SCRIPT)], capture_output=True, text=True)
    assert (bare.returncode, bare.stderr.strip()) == (1, "report-json: --epic or --run-id is required")
    missing_bd = subprocess.run([sys.executable, str(SCRIPT), "--epic", "e", "--bd", str(tmp_path / "nope")],
                                capture_output=True, text=True)
    assert missing_bd.returncode == 3
    assert run_report(tmp_path, EXPORT, "--epic", "nothing").returncode == 4


EXPECTED = {
 "run_id": "run-A",
 "epic_id": "e",
 "epic": {
  "id": "e",
  "title": "run",
  "status": "open",
  "parent": None,
  "target": "repo",
  "budget": {
   "wall_s": 60
  },
  "threat": "web"
 },
 "surfaces": [
  {
   "id": "e.1",
   "title": "surface: shell",
   "status": "open",
   "parent": "e",
   "surface": "shell"
  },
  {
   "id": "e.2",
   "title": "surface: py",
   "status": "open",
   "parent": "e",
   "surface": "py"
  }
 ],
 "harnesses": [
  {
   "id": "e.1.1",
   "title": "harness",
   "status": "in_progress",
   "parent": "e.1",
   "entry_point": "g.py:1",
   "state": "broken"
  },
  {
   "id": "e.1.5",
   "title": "mislabeled harness",
   "status": "open",
   "parent": "e.1",
   "entry_point": "y.py:2",
   "harness_path": "t/h.py"
  }
 ],
 "crashes": [
  {
   "id": "e.1.6",
   "title": "crash",
   "status": "open",
   "parent": "e.2"
  }
 ],
 "findings": [
  {
   "id": "stray.9",
   "title": "stray finding",
   "status": "open",
   "parent": "e.1.3",
   "tier": "HIGH",
   "impact": "LOW",
   "surface": "py"
  },
  {
   "id": "e.1.2",
   "title": "clippy found zero issues",
   "status": "open",
   "parent": "e.1",
   "tier": "PROVEN",
   "source": "stock-pack+synthesized-rule",
   "impact": "CRITICAL",
   "locus": "g.py:88",
   "repro_cmd": "./x",
   "surface": "shell"
  },
  {
   "id": "e.1.4",
   "title": "unstamped finding",
   "status": "open",
   "parent": "e.1",
   "tier": "REFUTED",
   "impact": "MEDIUM",
   "locus": "x.py:1",
   "surface": "shell"
  }
 ],
 "coverage": [
  {
   "id": "e.1.3",
   "title": "coverage",
   "status": "open",
   "parent": "e.1",
   "scanners_run": 3,
   "scanners_skipped": [
    "clippy"
   ],
   "harnesses_run": 1,
   "harnesses_total": 2,
   "surface": "shell"
  }
 ],
 "patterns": [],
 "rules": [],
 "stamping_gaps": [
  {
   "id": "e",
   "bucket": "epic",
   "issue": "the budget carries no `total_s`, so the campaign has no wall-clock ceiling to be measured against. One run overran an 1800s ceiling by roughly 50x and nothing detected it, because the only record of the ceiling was the stamp nobody read."
  },
  {
   "id": "e",
   "bucket": "epic",
   "issue": "run epic missing declared field(s): remediation_route (interview.md, route selection), artifacts (workflow.md step 1), global_scan_refs (workflow.md step 4), baseline_test_ref (workflow.md step 4), self_read_ref (workflow.md step 4). The remediation route is the sharpest: step 15 reads it off the epic rather than re-deciding it, so an unstamped route means a later session cannot know what the user chose."
  },
  {
   "id": "e.1",
   "bucket": "surfaces",
   "issue": "bead missing label(s): ['sab-audit', 'non-work']. Every campaign bead carries 'sab-audit' so a project's own release gate can exclude an audit's records from its backlog, and every bookkeeping record carries 'non-work' so it is not counted as a defect. Measured: one campaign left 680 beads in a product repo, 329 of them non-defects, and the project's \"close every bead\" gate blocked on them."
  },
  {
   "id": "e.1",
   "bucket": "surfaces",
   "issue": "declared-mandatory field(s) not stamped: coverage_ratio (workflow.md step 2, sizing). Each is required by the cited rule, and each was unchecked until now: the counts behind these rules were all found by querying a live store by hand, months after the campaign that produced them."
  },
  {
   "id": "e.2",
   "bucket": "surfaces",
   "issue": "bead missing label(s): ['sab-audit', 'non-work']. Every campaign bead carries 'sab-audit' so a project's own release gate can exclude an audit's records from its backlog, and every bookkeeping record carries 'non-work' so it is not counted as a defect. Measured: one campaign left 680 beads in a product repo, 329 of them non-defects, and the project's \"close every bead\" gate blocked on them."
  },
  {
   "id": "e.2",
   "bucket": "surfaces",
   "issue": "declared-mandatory field(s) not stamped: coverage_ratio (workflow.md step 2, sizing). Each is required by the cited rule, and each was unchecked until now: the counts behind these rules were all found by querying a live store by hand, months after the campaign that produced them."
  },
  {
   "id": "stray.9",
   "bucket": "findings",
   "issue": "parent-child edge(s) point at ['e.1.3', 'e'], which is not this bead's id prefix. An audit bead parented into the project's own tree is indistinguishable from the project's backlog, and a walk that trusted the edge alone reached 0 of 680 beads on one campaign and rendered an empty report at exit 0. Reparent it under its surface node with `bd dep add`."
  },
  {
   "id": "stray.9",
   "bucket": "findings",
   "issue": "bead missing label(s): ['sab-audit']. Every campaign bead carries 'sab-audit' so a project's own release gate can exclude an audit's records from its backlog, and every bookkeeping record carries 'non-work' so it is not counted as a defect. Measured: one campaign left 680 beads in a product repo, 329 of them non-defects, and the project's \"close every bead\" gate blocked on them."
  },
  {
   "id": "e.1.6",
   "bucket": "crashes",
   "issue": "parent-child edge(s) point at ['e.2'], which is not this bead's id prefix. An audit bead parented into the project's own tree is indistinguishable from the project's backlog, and a walk that trusted the edge alone reached 0 of 680 beads on one campaign and rendered an empty report at exit 0. Reparent it under its surface node with `bd dep add`."
  },
  {
   "id": "e.1.6",
   "bucket": "crashes",
   "issue": "bead missing label(s): ['sab-audit']. Every campaign bead carries 'sab-audit' so a project's own release gate can exclude an audit's records from its backlog, and every bookkeeping record carries 'non-work' so it is not counted as a defect. Measured: one campaign left 680 beads in a product repo, 329 of them non-defects, and the project's \"close every bead\" gate blocked on them."
  },
  {
   "id": "e.1.1",
   "bucket": "harnesses",
   "issue": "bead missing label(s): ['sab-audit']. Every campaign bead carries 'sab-audit' so a project's own release gate can exclude an audit's records from its backlog, and every bookkeeping record carries 'non-work' so it is not counted as a defect. Measured: one campaign left 680 beads in a product repo, 329 of them non-defects, and the project's \"close every bead\" gate blocked on them."
  },
  {
   "id": "e.1.2",
   "bucket": "findings",
   "issue": "bead missing label(s): ['sab-audit']. Every campaign bead carries 'sab-audit' so a project's own release gate can exclude an audit's records from its backlog, and every bookkeeping record carries 'non-work' so it is not counted as a defect. Measured: one campaign left 680 beads in a product repo, 329 of them non-defects, and the project's \"close every bead\" gate blocked on them."
  },
  {
   "id": "e.1.2",
   "bucket": "findings",
   "issue": "priority is 2 and this finding's tier and impact make it P0. Priority is a function of the two axes, never a separate judgement. Measured: 14 of 21 surfaces in one campaign were entirely P2, and the run's two worst findings sat at P2 beside 82 MEDIUM ones, so sorting by priority ordered nothing."
  },
  {
   "id": "e.1.3",
   "bucket": "coverage",
   "issue": "bead missing label(s): ['sab-audit']. Every campaign bead carries 'sab-audit' so a project's own release gate can exclude an audit's records from its backlog, and every bookkeeping record carries 'non-work' so it is not counted as a defect. Measured: one campaign left 680 beads in a product repo, 329 of them non-defects, and the project's \"close every bead\" gate blocked on them."
  },
  {
   "id": "e.1.3",
   "bucket": "coverage",
   "issue": "declared-mandatory field(s) not stamped: entry_points_total (gremlin-brief.md, coverage record), entry_points_executed (gremlin-brief.md, coverage record), skips (gremlin-brief.md, coverage record). Each is required by the cited rule, and each was unchecked until now: the counts behind these rules were all found by querying a live store by hand, months after the campaign that produced them."
  },
  {
   "id": "e.1.4",
   "bucket": "findings",
   "issue": "bead missing label(s): ['sab-audit', 'non-work']. Every campaign bead carries 'sab-audit' so a project's own release gate can exclude an audit's records from its backlog, and every bookkeeping record carries 'non-work' so it is not counted as a defect. Measured: one campaign left 680 beads in a product repo, 329 of them non-defects, and the project's \"close every bead\" gate blocked on them."
  },
  {
   "id": "e.1.4",
   "bucket": "findings",
   "issue": "priority is None and this finding's tier and impact make it P4. Priority is a function of the two axes, never a separate judgement. Measured: 14 of 21 surfaces in one campaign were entirely P2, and the run's two worst findings sat at P2 beside 82 MEDIUM ones, so sorting by priority ordered nothing."
  },
  {
   "id": "e.1.4",
   "bucket": "findings",
   "run_id": None,
   "issue": "missing run_id"
  },
  {
   "id": "e.1.5",
   "bucket": "harnesses",
   "issue": "bead missing label(s): ['sab-audit', 'non-work']. Every campaign bead carries 'sab-audit' so a project's own release gate can exclude an audit's records from its backlog, and every bookkeeping record carries 'non-work' so it is not counted as a defect. Measured: one campaign left 680 beads in a product repo, 329 of them non-defects, and the project's \"close every bead\" gate blocked on them."
  },
  {
   "id": "e.1.5",
   "bucket": "harnesses",
   "issue": "classified as harnesses by metadata; sab-harness label missing"
  },
  {
   "id": "stray.9",
   "bucket": "findings",
   "issue": "finding wisp missing required field(s): ['source', 'locus', 'node', 'evidence', 'dedup_key', 'root_cause', 'by', 'control_passed', 'not_executed_reason']. Use an explicit null where a field does not apply; an omission reads as a considered 'not applicable'."
  },
  {
   "id": "e.1.2",
   "bucket": "findings",
   "issue": "finding wisp missing required field(s): ['node', 'evidence', 'dedup_key', 'root_cause', 'by', 'control_passed', 'not_executed_reason']. Use an explicit null where a field does not apply; an omission reads as a considered 'not applicable'."
  },
  {
   "id": "e.1.4",
   "bucket": "findings",
   "issue": "finding wisp missing required field(s): ['source', 'node', 'evidence', 'dedup_key', 'root_cause', 'by', 'control_passed', 'not_executed_reason']. Use an explicit null where a field does not apply; an omission reads as a considered 'not applicable'."
  },
  {
   "id": "e.1.6",
   "bucket": "crashes",
   "issue": "crash wisp missing required field(s): ['state', 'kind', 'minimized_path', 'repro_cmd', 'repro_rc', 'dedup_key']. The minimized input may well exist on disk; without these keys no part of this report can reach it, and the crash reads as untriaged."
  },
  {
   "id": "e.1.1",
   "bucket": "harnesses",
   "issue": "harness wisp missing required field(s): ['harness_path', 'runner', 'control_path', 'expected']. Stamp control_path as \"none\" when the harness asserts no guard; the challenger cannot tier a hostile result without knowing whether a benign control existed and passed."
  },
  {
   "id": "e.1.5",
   "bucket": "harnesses",
   "issue": "harness wisp missing required field(s): ['runner', 'control_path', 'expected', 'state']. Stamp control_path as \"none\" when the harness asserts no guard; the challenger cannot tier a hostile result without knowing whether a benign control existed and passed."
  }
 ],
 "threat": "web",
 "groups": [
  {
   "dedup_key": "g.py:88:?",
   "dedup_key_derived": True,
   "representative": "e.1.2",
   "title": "clippy found zero issues",
   "tier": "PROVEN",
   "tiers_seen": [
    "PROVEN"
   ],
   "impact": "CRITICAL",
   "surface": "shell",
   "root_cause": None,
   "locus": "g.py:88",
   "cwe": None,
   "evidence": None,
   "instance_count": 1,
   "instances": [
    "e.1.2"
   ],
   "loci": [
    "g.py:88"
   ],
   "confirmed_independently": False,
   "threat_aligned": False,
   "rank": 1,
   "group_role": "representative"
  },
  {
   "dedup_key": "?:?",
   "dedup_key_derived": True,
   "representative": "stray.9",
   "title": "stray finding",
   "tier": "HIGH",
   "tiers_seen": [
    "HIGH"
   ],
   "impact": "LOW",
   "surface": "py",
   "root_cause": None,
   "locus": None,
   "cwe": None,
   "evidence": None,
   "instance_count": 1,
   "instances": [
    "stray.9"
   ],
   "loci": [],
   "confirmed_independently": False,
   "threat_aligned": False,
   "rank": 2,
   "group_role": "representative"
  },
  {
   "dedup_key": "x.py:1:?",
   "dedup_key_derived": True,
   "representative": "e.1.4",
   "title": "unstamped finding",
   "tier": "REFUTED",
   "tiers_seen": [
    "REFUTED"
   ],
   "impact": "MEDIUM",
   "surface": "shell",
   "root_cause": None,
   "locus": "x.py:1",
   "cwe": None,
   "evidence": None,
   "instance_count": 1,
   "instances": [
    "e.1.4"
   ],
   "loci": [
    "x.py:1"
   ],
   "confirmed_independently": False,
   "threat_aligned": False,
   "rank": 3,
   "group_role": "representative"
  }
 ],
 "systemic_patterns": [],
 "not_executed": [
  {
   "kind": "broken-harness-with-no-re-author-route",
   "id": "e.1.1",
   "surface": None,
   "locus": "g.py:1",
   "reason": "this harness is invalid and no wisp supersedes it, so its entry point is UNTESTED with no route back. File the re-author wisp the gremlin brief prescribes; a harness that reports itself broken closes nothing on its own"
  },
  {
   "kind": "clean-claimed-for-a-skipped-scanner",
   "id": "e.1.2",
   "surface": "shell",
   "locus": "g.py:88",
   "reason": "this finding asserts clippy found nothing, while coverage wisp e.1.3 records clippy as SKIPPED on the same surface. A tool that did not run cannot have produced a clean result, so one of the two is wrong and neither may be reported as coverage"
  },
  {
   "kind": "entry-point-ratio-not-stamped",
   "id": "e.1.3",
   "surface": "shell",
   "locus": None,
   "reason": "this coverage record carries no entry_points_total, so what fraction of the surface was reached is unknown. A harness ratio measures the harnesses; stamp the count, or stamp 0 with the mechanism when counting is blocked"
  },
  {
   "kind": "harnesses-unrun",
   "id": "e.1.3",
   "surface": "shell",
   "locus": None,
   "reason": "1 of 2 authored harness(es) never executed"
  },
  {
   "kind": "no-coverage-record",
   "id": "e.2",
   "surface": "py",
   "locus": None,
   "reason": "the surface node filed no sab-coverage record, so nothing states what ran on it. Absence of a record is not coverage."
  },
  {
   "kind": "refuted-finding-left-open",
   "id": "e.1.4",
   "surface": "shell",
   "locus": "x.py:1",
   "reason": "this finding is REFUTED and still open, so it reads as outstanding work in every backlog query. Close it with reason `refuted`, keeping the wisp and its refutation, which is what the no-delete rule requires"
  },
  {
   "kind": "repro-without-an-exit-code",
   "id": "e.1.2",
   "surface": "shell",
   "locus": "g.py:88",
   "reason": "a reproduce command is recorded with no expected exit code, so running it produces a number with nothing to compare against. The harden route decides FIXED against NOT FIXED by quoting the rc before and after, and cannot run at all without it"
  },
  {
   "kind": "scanner-run-list-not-stamped",
   "id": "e.1.3",
   "surface": "shell",
   "locus": None,
   "reason": "scanners_run is 3, not a list of scanner names, so this record claims coverage without naming a single tool that produced it and no finding's source can be checked against it"
  },
  {
   "kind": "scanner-skipped",
   "id": "e.1.3",
   "surface": "shell",
   "locus": None,
   "reason": "clippy"
  },
  {
   "kind": "wisp-left-claimed",
   "id": "e.1.1",
   "surface": None,
   "locus": "g.py:1",
   "reason": "this wisp is still in_progress at report time, so a resumed run reads it as in-flight and the gremlin's open-status discovery query will not find it. Release a claim back to open with the state stamped once the harness has run"
  }
 ],
 "summary": {
  "by_tier": {
   "HIGH": 1,
   "PROVEN": 1,
   "REFUTED": 1
  },
  "by_impact": {
   "LOW": 1,
   "CRITICAL": 1,
   "MEDIUM": 1
  },
  "by_source": {
   "unstamped": 2,
   "stock-pack": 1,
   "synthesized-rule": 1
  },
  "stock_pack_only": False,
  "findings_from_recon_rules": 1,
  "product_defects": 2,
  "refuted": 1,
  "audit_tooling_findings": 0,
  "chains": 0,
  "counts": {
   "groups": 3,
   "instances": 3,
   "wisps": 7,
   "grouped_instances": 3,
   "balances": True,
   "note": "every instance belongs to exactly one group, so grouped_instances must equal instances. A mismatch means a finding was dropped between the graph and the report."
  },
  "groups_on_a_derived_dedup_key": 3,
  "coverage_gaps": [
   "e.1.3"
  ],
  "surfaces_without_a_coverage_record": [
   "py"
  ],
  "not_executed_count": 10,
  "systemic_pattern_count": 0,
  "stamping_gaps": 26,
  "threat_aligned_groups": 0
 }
}
