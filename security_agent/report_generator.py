import json
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .config import SEVERITIES

SCHEMA_VERSION = "1.0"
LIMITATIONS = [
    "Static analysis only: scanners and heuristics can miss vulnerabilities and can flag harmless code. Nothing was executed or exploited.",
    "Contextual validation uses simple pattern heuristics on the enclosing function; it is not data-flow analysis across files.",
    "Only changed Python files are scanned by Bandit/Semgrep; non-Python files (templates, YAML, JS) are listed but not analysed.",
    "pip-audit is a dependency (SCA) check, not a changed-line check: it runs only when a requirements file changes and needs network access.",
    "Rate limiting, authorisation design and business-logic flaws are mostly invisible to generic scanners; the local Semgrep rules cover only a few CyberRange-specific patterns.",
    "STRIDE mapping explains likely impact from the pattern; it does not replace a threat model.",
    "Severity/confidence are estimates for triage. A human reviewer must confirm every finding and approve every false-positive suppression.",
]


def sort_key(f):
    return (-SEVERITIES.index(f.severity), 0 if f.attribution == "new_in_pr" else 1, f.file, f.start_line)


def build_report(*, pr: dict, changed: list, runs: list, active: list, suppressed: list, raw_count: int,
                 correlated_count: int, errors: list, fp_warnings: list, metadata_source: str, warnings: list = None) -> dict:
    reasons = list(errors)
    for r in runs:
        if r.status in ("not_installed", "failed", "timeout", "invalid_output"):
            reasons.append(f"scanner '{r.name}' {r.status}: {r.error}")
    ok_scanners = [r.name for r in runs if r.status == "ok"]
    has_py = any(c.scanned for c in changed)
    if has_py and len([r for r in runs if r.status == "ok"]) < 2:
        reasons.append(f"fewer than two scanners completed successfully (completed: {ok_scanners or 'none'})")
    complete = not reasons
    active = sorted(active, key=sort_key)
    by_sev = {s: sum(1 for f in active if f.severity == s) for s in reversed(SEVERITIES)}
    not_scanned = [{"item": c.path, "reason": c.skip_reason} for c in changed if not c.scanned]
    not_scanned += [{"item": f"scanner {r.name}", "reason": r.error or r.status} for r in runs if r.status != "ok"]
    return {
        "schema_version": SCHEMA_VERSION,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "tool": {"name": "cyberrange-security-agent", "version": __version__},
        "review": {"status": "complete" if complete else "incomplete", "complete": complete, "incomplete_reasons": reasons, "warnings": list(warnings or []),
                   "changed_file_count": len(changed), "scanners_ok": ok_scanners},
        "pull_request": {**pr, "metadata_source": metadata_source},
        "changed_files": [{"path": c.path, "status": c.status, "old_path": c.old_path,
                           "added_line_ranges": [list(r) for r in c.added_ranges], "scanned": c.scanned,
                           "skip_reason": c.skip_reason} for c in changed],
        "scanners": [{"name": r.name, "status": r.status, "version": r.version, "command": r.command, "exit_code": r.exit_code,
                      "error": r.error, "files_scanned": r.files_scanned, "raw_result_count": r.raw_result_count, "notes": r.notes}
                     for r in runs],
        "summary": {"active_findings": len(active), "by_severity": by_sev,
                    "by_verdict": {v: sum(1 for f in active if f.validation.get("verdict") == v)
                                   for v in ("actionable", "needs_human_review", "likely_false_positive", "insufficient_evidence")},
                    "by_attribution": {a: sum(1 for f in active if f.attribution == a)
                                       for a in ("new_in_pr", "existing_in_modified_file", "not_line_attributable")},
                    "suppressed_false_positives": len(suppressed), "raw_scanner_results": raw_count,
                    "findings_after_correlation": correlated_count},
        "findings": [asdict(f) for f in active],
        "suppressed_false_positives": [asdict(f) for f in suppressed],
        "false_positive_store_warnings": fp_warnings,
        "not_scanned": not_scanned,
        "limitations": LIMITATIONS,
        "human_review": {"required": True,
                         "statement": "This agent is advisory. It never edits, commits, approves or merges code. A human reviewer must "
                                      "confirm each finding and approve any false-positive suppression.",
                         "agent_file_modifications": "none"},
    }


def _cell(text) -> str:
    return str(text if text not in (None, "") else "-").replace("|", "\\|").replace("\n", " ")


def to_markdown(r: dict) -> str:
    L, pr, rv, sm = [], r["pull_request"], r["review"], r["summary"]
    L += ["# CyberRange Security Review Report", ""]
    if rv["complete"]:
        L += ["> **Scan status: COMPLETE** - every scanner that applied ran successfully. Human review is still required.", ""]
    else:
        L += ["> **Scan status: INCOMPLETE - do NOT treat this as a clean review.**", ""]
        L += [f"> - {x}" for x in rv["incomplete_reasons"]] + [""]
    if rv.get("warnings"):
        L += ["**Warnings (do not affect scan completeness):**"] + [f"- {w}" for w in rv["warnings"]] + [""]
    L += ["## Pull request", "", "| Field | Value |", "|---|---|"]
    for k in ("repository", "number", "title", "author", "url", "base_ref", "head_ref", "base_sha", "head_sha", "metadata_source"):
        L.append(f"| {k} | {_cell(pr.get(k))} |")
    L += ["", f"Generated: {r['generated_at']} by {r['tool']['name']} {r['tool']['version']}", "",
          "## Summary", "", f"- Raw scanner results: **{sm['raw_scanner_results']}** -> after correlation: **{sm['findings_after_correlation']}**",
          f"- Active findings: **{sm['active_findings']}**; suppressed human-approved false positives: **{sm['suppressed_false_positives']}**",
          "- By severity: " + ", ".join(f"{k} {v}" for k, v in sm["by_severity"].items()),
          "- By validation verdict: " + ", ".join(f"{k} {v}" for k, v in sm["by_verdict"].items()),
          "- By attribution: " + ", ".join(f"{k} {v}" for k, v in sm["by_attribution"].items()), ""]
    L += ["## Changed files", ""]
    if not r["changed_files"]:
        L += ["_The diff is empty: no changed files._", ""]
    else:
        L += ["| File | Status | Added line ranges | Scanned | Note |", "|---|---|---|---|---|"]
        for c in r["changed_files"]:
            rng = ", ".join(f"{a}-{b}" if a != b else str(a) for a, b in c["added_line_ranges"]) or "-"
            name = c["path"] + (f" (from {c['old_path']})" if c["old_path"] else "")
            L.append(f"| `{_cell(name)}` | {c['status']} | {rng} | {'yes' if c['scanned'] else 'no'} | {_cell(c['skip_reason'])} |")
        L.append("")
    L += ["## Scanner execution", "", "| Scanner | Status | Version | Files | Raw results | Error / note |", "|---|---|---|---|---|---|"]
    for s in r["scanners"]:
        note = s["error"] or "; ".join(s["notes"])
        L.append(f"| {s['name']} | {s['status']} | {_cell(s['version'])} | {len(s['files_scanned'])} | {s['raw_result_count']} | {_cell(note)} |")
    L.append("")
    if r["not_scanned"]:
        L += ["### Not scanned / incomplete coverage", ""] + [f"- `{n['item']}`: {n['reason']}" for n in r["not_scanned"]] + [""]
    L += ["## Findings", "", "Severity = how bad if real. Confidence = how sure the agent is. Validation is automated reasoning, **not** manual confirmation.", ""]
    if not r["findings"]:
        L += ["_No active findings._", ""]
    noise = [f for f in r["findings"] if f["severity"] == "Informational" and f["validation"].get("verdict") == "likely_false_positive"]
    shown = [f for f in r["findings"] if f not in noise]
    if noise:
        L += [f"_{len(noise)} Informational finding(s) judged likely false positives are listed compactly at the end of this section "
              "(full detail is in report.json)._", ""]
    for f in shown:
        lines = f"{f['start_line']}" if f["start_line"] == f["end_line"] else f"{f['start_line']}-{f['end_line']}"
        L += [f"### {f['id']} - {f['title']}", "",
              "| Field | Value |", "|---|---|",
              f"| File / lines | `{f['file']}` : {lines} |", f"| Severity | **{f['severity']}** |", f"| Confidence | **{f['confidence']}** |",
              f"| Category | {f['category']} ({', '.join('CWE-' + str(c) for c in f['cwe']) or 'no CWE'}) |",
              f"| Attribution | {f['attribution']} |", f"| Scanners (correlated) | {', '.join(f['scanners'])} - rules: {', '.join(f['rule_ids'])} |",
              f"| Validation verdict | **{f['validation'].get('verdict')}** |", f"| Human-review status | {f['review_status']} |", "",
              "**Evidence**", "", "```python", f["evidence"] or "(source lines unavailable)", "```", "",
              f"**Explanation:** {f['explanation'].replace(chr(10), ' ')}", "",
              f"**Validation reasoning:** {f['validation'].get('reasoning')}", "",
              f"**Severity rationale:** {f['severity_rationale']}", "", f"**Confidence rationale:** {f['confidence_rationale']}", "",
              "**STRIDE mapping**", ""]
        L += [f"- **{s['category']}** - {s['reason']}" for s in f["stride"]]
        L += ["", f"**Potential impact:** {f['impact']}", "", f"**Recommended remediation:** {f['remediation']}", "",
              f"**Original scanner results ({len(f['sources'])}):** " + "; ".join(
                  f"{s['scanner']} {s['rule_id']} @ line {s['line']}" for s in f["sources"]), ""]
    if noise:
        L += ["### Low-signal findings (collapsed)", "", "| ID | File:line | Rule | Why it is low signal |", "|---|---|---|---|"]
        for f in noise:
            L.append(f"| {f['id']} | `{f['file']}`:{f['start_line']} | {_cell(', '.join(f['rule_ids']))} | {_cell(f['validation'].get('reasoning'))} |")
        L.append("")
    L += ["## Suppressed false positives (human-approved)", ""]
    if not r["suppressed_false_positives"]:
        L += ["_None._", ""]
    for f in r["suppressed_false_positives"]:
        fp = f["false_positive_record"]
        L += [f"- `{f['id']}` {f['rule_ids']} in `{f['file']}`:{f['start_line']} - approved by **{fp['approved_by']}** on {fp['approved_at']} "
              f"({fp['id']}): {fp['reason']}"]
    if r["false_positive_store_warnings"]:
        L += ["", "**False-positive store warnings:**"] + [f"- {w}" for w in r["false_positive_store_warnings"]]
    L += ["", "## Known limitations", ""] + [f"- {x}" for x in r["limitations"]]
    L += ["", "## Human review", "", r["human_review"]["statement"], ""]
    return "\n".join(L)


def write_reports(report: dict, output_dir: str) -> list:
    errors, out = [], Path(output_dir)
    try:
        out.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        return [f"cannot create output directory {out}: {exc}"]
    for name, producer in (("report.json", lambda: json.dumps(report, indent=2, ensure_ascii=False) + "\n"),
                           ("report.md", lambda: to_markdown(report))):
        try:
            (out / name).write_text(producer(), encoding="utf-8")
        except Exception as exc:
            errors.append(f"cannot write {name}: {exc}")
    return errors
