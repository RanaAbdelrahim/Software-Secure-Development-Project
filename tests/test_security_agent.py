import json
import subprocess
from types import SimpleNamespace

import pytest

from security_agent import scanner, normalizer, correlator, false_positives, severity, validator
from security_agent.config import ScannerRun, Finding
from security_agent.pr_analyzer import parse_unified_diff, decide_scannable, attribute_finding
from security_agent.report_generator import build_report, to_markdown, write_reports
from security_agent.stride_mapper import map_stride
from security_agent import main as agent_main

DIFF = """diff --git a/app.py b/app.py
--- a/app.py
+++ b/app.py
@@ -1,3 +1,4 @@
 keep
+new1
+new2
 keep2
-old
@@ -10,0 +12 @@
+later
diff --git a/logo.png b/logo.png
Binary files a/logo.png and b/logo.png differ
diff --git a/old.py b/new.py
similarity index 90%
rename from old.py
rename to new.py
diff --git a/gone.py b/gone.py
deleted file mode 100644
--- a/gone.py
+++ /dev/null
@@ -1,2 +0,0 @@
-x
-y
diff --git a/added.py b/added.py
new file mode 100644
--- /dev/null
+++ b/added.py
@@ -0,0 +1,2 @@
+a = 1
+b = 2
diff --git a/notes.md b/notes.md
--- a/notes.md
+++ b/notes.md
@@ -1 +1 @@
-a
+b
"""


def mk(**kw):
    base = dict(title="t", scanners=["bandit"], rule_ids=["B608"], file="app.py", start_line=10, end_line=10,
                severity="Medium", confidence="Low", category="sql_injection", evidence="x", explanation="e")
    base.update(kw)
    return normalizer.finalize(Finding(**base))


def test_diff_parsing_statuses_and_added_ranges():
    files = {f.path: f for f in parse_unified_diff(DIFF)}
    assert files["app.py"].added_ranges == [(2, 3), (12, 12)]
    assert files["logo.png"].is_binary
    assert files["new.py"].status == "renamed" and files["new.py"].old_path == "old.py"
    assert files["gone.py"].status == "deleted" and files["gone.py"].added_ranges == []
    assert files["added.py"].status == "added" and files["added.py"].added_ranges == [(1, 2)]


def test_only_changed_python_files_are_scannable():
    files = {f.path: f for f in decide_scannable(parse_unified_diff(DIFF))}
    assert files["app.py"].scanned and files["new.py"].scanned and files["added.py"].scanned
    assert not files["logo.png"].scanned and "binary" in files["logo.png"].skip_reason
    assert not files["gone.py"].scanned and "deleted" in files["gone.py"].skip_reason
    assert not files["notes.md"].scanned and "unsupported" in files["notes.md"].skip_reason


def test_attribution_new_existing_and_unattributable():
    changed = {f.path: f for f in parse_unified_diff(DIFF)}
    assert attribute_finding("app.py", 2, 2, changed) == "new_in_pr"
    assert attribute_finding("app.py", 5, 5, changed) == "existing_in_modified_file"
    assert attribute_finding("added.py", 1, 1, changed) == "new_in_pr"
    assert attribute_finding("other.py", 1, 1, changed) == "not_line_attributable"
    assert attribute_finding("app.py", 0, 0, changed) == "not_line_attributable"


def test_empty_diff_gives_no_files_and_complete_empty_report():
    assert parse_unified_diff("") == []
    rep = build_report(pr={}, changed=[], runs=[], active=[], suppressed=[], raw_count=0, correlated_count=0,
                       errors=[], fp_warnings=[], metadata_source="test")
    assert rep["review"]["complete"] and rep["findings"] == []
    assert "diff is empty" in to_markdown(rep)


def test_bandit_result_is_normalised(tmp_path):
    (tmp_path / "app.py").write_text("a=1\nq = 'SELECT ' + x\nb=2\n")
    run = ScannerRun(name="bandit", status="ok", raw={"results": [{
        "test_id": "B608", "test_name": "hardcoded_sql_expressions", "issue_text": "SQL built by string", "issue_severity": "MEDIUM",
        "issue_confidence": "LOW", "filename": "./app.py", "line_number": 2, "line_range": [2], "issue_cwe": {"id": 89}}]})
    [f] = normalizer.normalize(run, str(tmp_path))
    assert (f.file, f.start_line, f.severity, f.confidence, f.category) == ("app.py", 2, "Medium", "Low", "sql_injection")
    assert f.evidence == "q = 'SELECT ' + x" and f.id.startswith("SA-") and f.sources[0]["scanner"] == "bandit"


def test_semgrep_result_is_normalised_and_rule_prefix_stripped(tmp_path):
    (tmp_path / "app.py").write_text("x=1\n")
    run = ScannerRun(name="semgrep", status="ok", raw={"results": [{
        "check_id": "home.me.security_agent.cyberrange.tainted-sql", "path": "app.py", "start": {"line": 1}, "end": {"line": 1},
        "extra": {"severity": "ERROR", "message": "m", "lines": "requires login", "metadata": {"cwe": ["CWE-89: SQL Injection"], "confidence": "HIGH"}}}]})
    [f] = normalizer.normalize(run, str(tmp_path))
    assert f.rule_ids == ["cyberrange.tainted-sql"] and f.severity == "High" and f.category == "sql_injection"
    assert f.evidence == "x=1"


def test_pip_audit_result_is_normalised(tmp_path):
    (tmp_path / "requirements.txt").write_text("Flask==3.1.0\n")
    run = ScannerRun(name="pip-audit", status="ok", raw={"dependencies": [{"name": "flask", "version": "3.1.0", "_requirements_file": "requirements.txt",
        "vulns": [{"id": "PYSEC-1", "aliases": ["CVE-1"], "fix_versions": ["3.1.1"], "description": "denial of service"}]}]})
    [f] = normalizer.normalize(run, str(tmp_path))
    assert f.category == "vulnerable_dependency" and f.start_line == 1 and "3.1.1" in f.remediation


def test_duplicate_results_from_two_scanners_are_merged_and_sources_kept():
    a = mk(scanners=["bandit"], rule_ids=["B608"], start_line=142, end_line=142)
    b = mk(scanners=["semgrep"], rule_ids=["cyberrange.tainted-sql"], start_line=143, end_line=143, severity="High", confidence="High")
    [m] = correlator.correlate([a, b])
    assert m.scanners == ["bandit", "semgrep"] and set(m.rule_ids) == {"B608", "cyberrange.tainted-sql"}
    assert m.severity == "High" and m.confidence == "High"


def test_unrelated_findings_in_same_file_are_not_merged():
    a = mk(start_line=10, end_line=10, category="sql_injection")
    b = mk(start_line=11, end_line=11, category="insecure_config", rule_ids=["B201"])
    c = mk(start_line=200, end_line=200, category="sql_injection")
    assert len(correlator.correlate([a, b, c])) == 3


def test_dependency_findings_merge_only_for_same_advisory():
    d1 = mk(category="vulnerable_dependency", file="requirements.txt", rule_ids=["PYSEC-1"], scanners=["pip-audit"], start_line=1, end_line=1)
    d2 = mk(category="vulnerable_dependency", file="requirements.txt", rule_ids=["PYSEC-1"], scanners=["pip-audit"], start_line=1, end_line=1)
    d3 = mk(category="vulnerable_dependency", file="requirements.txt", rule_ids=["PYSEC-2"], scanners=["pip-audit"], start_line=1, end_line=1)
    assert len(correlator.correlate([d1, d2, d3])) == 2


def test_stride_mapping_has_reasons_and_uses_context():
    f = mk(category="sql_injection", evidence="SELECT * FROM users WHERE username='%s' -- login password")
    cats = {s["category"] for s in map_stride(f)}
    assert {"Tampering", "Information Disclosure", "Spoofing"} <= cats
    assert all(s["reason"] for s in map_stride(f))
    plain = {s["category"] for s in map_stride(mk(category="sql_injection", evidence="SELECT * FROM challenges"))}
    assert "Spoofing" not in plain


def test_dependency_stride_follows_advisory_text():
    f = mk(category="vulnerable_dependency", explanation="allows denial of service via crafted request", evidence="flask==1")
    assert [s["category"] for s in map_stride(f)] == ["Denial of Service"]


def test_severity_downgraded_for_false_positive_and_critical_needs_corroboration():
    fp = mk(severity="High"); fp.validation = {"verdict": "likely_false_positive"}
    severity.assign(fp); assert fp.severity == "Low" and "false positive" in fp.severity_rationale
    one = mk(scanners=["semgrep"], severity="High", confidence="High"); one.validation = {"verdict": "actionable", "route_reachable": True, "evidence_found": True}
    severity.assign(one); assert one.severity == "High"
    two = mk(scanners=["bandit", "semgrep"], severity="High", confidence="High"); two.validation = {"verdict": "actionable", "route_reachable": True, "evidence_found": True}
    severity.assign(two); assert two.severity == "Critical"
    unsure = mk(severity="High", confidence="High"); unsure.validation = {"verdict": "needs_human_review"}
    severity.assign(unsure); assert unsure.confidence == "Medium"


def _code(tmp_path, text, **kw):
    (tmp_path / "app.py").write_text(text)
    f = mk(evidence=text.splitlines()[2], start_line=3, end_line=3, **kw)
    validator.validate(f, str(tmp_path)); return f


def test_validator_flags_formatted_sql_with_request_data_as_actionable(tmp_path):
    code = "@app.route('/s')\ndef s():\n    q=request.args.get('q'); db.execute(f\"SELECT * FROM t WHERE a='{q}'\")\n"
    assert _code(tmp_path, code).validation["verdict"] == "actionable"


def test_validator_marks_parameterised_sql_as_likely_false_positive(tmp_path):
    code = "@app.route('/s')\ndef s():\n    db.execute('SELECT * FROM t WHERE a=?', (x,))\n"
    assert _code(tmp_path, code).validation["verdict"] == "likely_false_positive"


def test_validator_insufficient_evidence_when_file_missing(tmp_path):
    f = mk(file="missing.py", evidence="")
    validator.validate(f, str(tmp_path)); assert f.validation["verdict"] == "insufficient_evidence"


def test_validator_treats_test_files_as_false_positive(tmp_path):
    (tmp_path / "tests").mkdir(); (tmp_path / "tests" / "test_x.py").write_text("assert 1\n")
    f = mk(file="tests/test_x.py", category="code_quality", evidence="assert 1", start_line=1, end_line=1)
    validator.validate(f, str(tmp_path)); assert f.validation["verdict"] == "likely_false_positive"


def _entry(f, **over):
    e = {"id": "FP-001", "finding_id": f.id, "scanner": "bandit", "rule_id": "B608", "file": f.file, "snippet_sha256": f.fingerprint,
         "decision": "false_positive", "reason": "reviewed: constant string, no user data", "approved_by": "Alice Student",
         "approved_at": "2026-12-01T10:00:00+00:00", "approval_method": "human_cli"}
    e.update(over); return e


def test_approved_false_positive_suppresses_only_exact_scope():
    f = mk(); other_file = mk(file="other.py"); other_code = mk(evidence="different code"); other_rule = mk(rule_ids=["B999"])
    active, suppressed = false_positives.apply([f, other_file, other_code, other_rule], [_entry(f)])
    assert suppressed == [f] and f.review_status == "suppressed_false_positive_human_approved"
    assert len(active) == 3


@pytest.mark.parametrize("override,reason_part", [
    ({"approved_by": "security-agent"}, "automation"), ({"approved_by": "github-actions[bot]"}, "automation"),
    ({"approved_by": ""}, "missing"), ({"rule_id": "*"}, "wildcard"), ({"file": "*.py"}, "wildcard"),
    ({"reason": "no"}, "short"), ({"approval_method": "agent"}, "human_cli")])
def test_invalid_or_automated_approvals_are_rejected(override, reason_part):
    problem = false_positives.validate_entry(_entry(mk(), **override))
    assert problem and reason_part in problem


def test_store_ignores_invalid_entries_with_warning(tmp_path):
    f = mk(); store = tmp_path / "fp.json"
    store.write_text(json.dumps({"entries": [_entry(f), _entry(f, id="FP-002", approved_by="bot")]}))
    valid, warnings = false_positives.load_store(store)
    assert [e["id"] for e in valid] == ["FP-001"] and "FP-002" in warnings[0]


def test_expired_entry_is_ignored(tmp_path):
    f = mk(); store = tmp_path / "fp.json"
    store.write_text(json.dumps({"entries": [_entry(f, expires="2020-01-01")]}))
    valid, warnings = false_positives.load_store(store); assert valid == [] and "expired" in warnings[0]


def test_approve_requires_human_context_and_refuses_in_ci(tmp_path, monkeypatch):
    f = mk(); f.validation = {}
    report = {"findings": [{"id": f.id, "rule_ids": ["B608"], "file": f.file, "fingerprint": f.fingerprint, "start_line": 10, "end_line": 10,
                            "evidence": "x", "sources": [{"scanner": "bandit", "rule_id": "B608"}]}], "pull_request": {}}
    rp, store = tmp_path / "r.json", tmp_path / "fp.json"; rp.write_text(json.dumps(report))
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False); monkeypatch.delenv("CI", raising=False)
    with pytest.raises(ValueError):
        false_positives.approve(str(rp), f.id, "B608", "security-agent", "this is fine really", store)
    entry = false_positives.approve(str(rp), f.id, "B608", "Alice Student", "constant SQL string, reviewed", store)
    assert entry["approved_by"] == "Alice Student" and json.loads(store.read_text())["entries"][0]["rule_id"] == "B608"
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    with pytest.raises(PermissionError):
        false_positives.approve(str(rp), f.id, "B608", "Alice Student", "constant SQL string, reviewed", store)


def test_missing_scanner_is_reported_not_crashed(tmp_path, monkeypatch):
    monkeypatch.setattr(scanner, "find_executable", lambda name: None)
    run = scanner.run_bandit(str(tmp_path), ["app.py"])
    assert run.status == "not_installed" and "not found" in run.error


def test_scanner_timeout_is_reported(tmp_path, monkeypatch):
    monkeypatch.setattr(scanner, "find_executable", lambda name: "/bin/true")
    monkeypatch.setattr(scanner, "_version", lambda exe, pkg: "x")
    def boom(cmd, timeout, cwd): raise subprocess.TimeoutExpired(cmd, timeout)
    monkeypatch.setattr(scanner, "_run", boom)
    assert scanner.run_bandit(str(tmp_path), ["app.py"]).status == "timeout"


def test_invalid_scanner_output_is_reported(tmp_path, monkeypatch):
    monkeypatch.setattr(scanner, "find_executable", lambda name: "/bin/true")
    monkeypatch.setattr(scanner, "_version", lambda exe, pkg: "x")
    monkeypatch.setattr(scanner, "_run", lambda c, t, d: subprocess.CompletedProcess(c, 0, stdout="not json {", stderr=""))
    run = scanner.run_semgrep(str(tmp_path), ["app.py"])
    assert run.status == "invalid_output" and "not valid JSON" in run.error


def test_scanner_crash_exit_code_is_reported_as_failed(tmp_path, monkeypatch):
    monkeypatch.setattr(scanner, "find_executable", lambda name: "/bin/true")
    monkeypatch.setattr(scanner, "_version", lambda exe, pkg: "x")
    monkeypatch.setattr(scanner, "_run", lambda c, t, d: subprocess.CompletedProcess(c, 2, stdout="", stderr="boom"))
    assert scanner.run_bandit(str(tmp_path), ["app.py"]).status == "failed"


def test_bandit_exit_code_1_with_findings_is_success(tmp_path, monkeypatch):
    monkeypatch.setattr(scanner, "find_executable", lambda name: "/bin/true")
    monkeypatch.setattr(scanner, "_version", lambda exe, pkg: "x")
    monkeypatch.setattr(scanner, "_run", lambda c, t, d: subprocess.CompletedProcess(c, 1, stdout='{"results": [{"a": 1}], "errors": []}', stderr=""))
    run = scanner.run_bandit(str(tmp_path), ["app.py"]); assert run.status == "ok" and run.raw_result_count == 1


def test_failed_scanner_makes_report_incomplete():
    ok = ScannerRun(name="bandit", status="ok"); bad = ScannerRun(name="semgrep", status="not_installed", error="missing")
    cf = decide_scannable(parse_unified_diff(DIFF))
    rep = build_report(pr={}, changed=cf, runs=[ok, bad], active=[], suppressed=[], raw_count=0, correlated_count=0,
                       errors=[], fp_warnings=[], metadata_source="t")
    assert not rep["review"]["complete"] and any("semgrep" in r for r in rep["review"]["incomplete_reasons"])
    assert "INCOMPLETE" in to_markdown(rep)


def test_diff_unavailable_is_reported_as_incomplete(tmp_path):
    args = SimpleNamespace(repo=str(tmp_path), base="nope", head="nope2", diff_file=None, pr_number=None, github_repo=None,
                           pr_title="", scanners="", force_deps=False, semgrep_config="", fp_file=str(tmp_path / "fp.json"))
    rep = agent_main.run_review(args)
    assert rep["review"]["status"] == "incomplete" and any("diff" in r for r in rep["review"]["incomplete_reasons"])


def _report_with_finding():
    f = mk(); f.validation = {"verdict": "needs_human_review", "reasoning": "r"}; f.stride = map_stride(f)
    f.attribution = "new_in_pr"; severity.assign(f)
    run = ScannerRun(name="bandit", status="ok", version="bandit 1.9.4", files_scanned=["app.py"])
    return build_report(pr={"number": 7, "title": "T"}, changed=[], runs=[run], active=[f], suppressed=[], raw_count=1, correlated_count=1,
                        errors=[], fp_warnings=[], metadata_source="t")


def test_json_report_is_valid_and_has_required_fields(tmp_path):
    rep = _report_with_finding(); assert write_reports(rep, str(tmp_path)) == []
    data = json.loads((tmp_path / "report.json").read_text())
    for key in ("schema_version", "pull_request", "changed_files", "scanners", "findings", "limitations", "human_review", "review"):
        assert key in data
    for key in ("id", "title", "file", "start_line", "end_line", "severity", "confidence", "category", "stride", "evidence",
                "explanation", "impact", "remediation", "review_status", "validation", "sources"):
        assert key in data["findings"][0]
    assert data["human_review"]["required"] is True


def test_markdown_report_contains_key_sections(tmp_path):
    rep = _report_with_finding(); write_reports(rep, str(tmp_path))
    md = (tmp_path / "report.md").read_text()
    for part in ("# CyberRange Security Review Report", "## Scanner execution", "## Findings", "STRIDE mapping", "Recommended remediation",
                 "Human-review status", "## Known limitations", "pending_human_review"):
        assert part in md


def test_report_write_failure_is_reported_not_raised(tmp_path):
    blocker = tmp_path / "file"; blocker.write_text("x")
    assert write_reports(_report_with_finding(), str(blocker / "sub"))


@pytest.mark.skipif(scanner.find_executable("bandit") is None, reason="bandit not installed")
def test_agent_never_modifies_source_files(tmp_path):
    def git(*a): subprocess.run(["git", "-C", str(tmp_path), *a], check=True, capture_output=True)
    git("init", "-q", "-b", "main"); git("config", "user.email", "a@b.c"); git("config", "user.name", "t")
    (tmp_path / "app.py").write_text("x = 1\n"); git("add", "."); git("commit", "-qm", "base")
    git("checkout", "-qb", "pr"); (tmp_path / "app.py").write_text("x = 1\nimport subprocess\nsubprocess.call('ls', shell=True)\n")
    git("commit", "-qam", "change")
    before = (tmp_path / "app.py").read_text()
    code = agent_main.main(["review", "--repo", str(tmp_path), "--base", "main", "--head", "pr", "--scanners", "bandit",
                            "--output-dir", str(tmp_path / "out"), "--fp-file", str(tmp_path / "fp.json")])
    assert code == 0 and (tmp_path / "app.py").read_text() == before
    data = json.loads((tmp_path / "out" / "report.json").read_text())
    assert any("B602" in f["rule_ids"] and f["attribution"] == "new_in_pr" for f in data["findings"])
    assert data["changed_files"][0]["added_line_ranges"] == [[2, 3]]
