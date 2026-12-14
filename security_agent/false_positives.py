import json
import os
from datetime import datetime, timezone
from pathlib import Path

from .config import AUTOMATED_REVIEWER_NAMES, FALSE_POSITIVE_FILE

REQUIRED = ("id", "finding_id", "scanner", "rule_id", "file", "snippet_sha256", "decision",
            "reason", "approved_by", "approved_at", "approval_method")


def validate_entry(entry: dict) -> str:
    for key in REQUIRED:
        if not entry.get(key):
            return f"missing required field '{key}'"
    if entry["decision"] != "false_positive":
        return "decision must be 'false_positive'"
    if entry["approved_by"].strip().lower() in AUTOMATED_REVIEWER_NAMES or entry["approved_by"].lower().endswith("[bot]"):
        return "approver looks like automation; a named human must approve"
    if entry["approval_method"] != "human_cli":
        return "approval_method must be 'human_cli'"
    if any(ch in entry["file"] for ch in "*?[") or entry["rule_id"] in ("*", "all"):
        return "wildcard scope is not allowed (suppress one file + one rule + one code snippet)"
    if len(entry["reason"].strip()) < 10:
        return "reason is too short to be meaningful"
    return ""


def load_store(path=FALSE_POSITIVE_FILE):
    path = Path(path)
    if not path.exists():
        return [], []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return [], [f"false-positive file could not be read ({exc}); no suppressions applied"]
    valid, warnings = [], []
    today = datetime.now(timezone.utc).date().isoformat()
    for entry in data.get("entries", []):
        problem = validate_entry(entry)
        if not problem and entry.get("expires") and entry["expires"] < today:
            problem = f"expired on {entry['expires']}"
        if problem:
            warnings.append(f"entry {entry.get('id', '?')} ignored: {problem}")
        else:
            valid.append(entry)
    return valid, warnings


def apply(findings: list, entries: list):
    active, suppressed = [], []
    for f in findings:
        match = next((e for e in entries if e["file"] == f.file and e["rule_id"] in f.rule_ids
                      and e["snippet_sha256"] == f.fingerprint), None)
        if match:
            f.review_status = "suppressed_false_positive_human_approved"
            f.false_positive_record = {k: match[k] for k in ("id", "approved_by", "approved_at", "reason", "rule_id", "file")}
            suppressed.append(f)
        else:
            active.append(f)
    return active, suppressed


def approve(report_path: str, finding_id: str, rule_id: str, reviewer: str, reason: str, store_path=FALSE_POSITIVE_FILE) -> dict:
    if os.environ.get("GITHUB_ACTIONS") == "true" or os.environ.get("CI") == "true":
        raise PermissionError("false-positive approval is a human action and is refused inside CI")
    report = json.loads(Path(report_path).read_text(encoding="utf-8"))
    finding = next((f for f in report["findings"] if f["id"] == finding_id), None)
    if finding is None:
        raise KeyError(f"finding {finding_id} not found in {report_path}")
    if rule_id not in finding["rule_ids"]:
        raise ValueError(f"rule {rule_id} is not one of {finding['rule_ids']}; choose exactly one rule to scope the suppression")
    store = Path(store_path)
    data = json.loads(store.read_text(encoding="utf-8")) if store.exists() else {"schema_version": "1.0", "entries": []}
    entry = {
        "id": f"FP-{len(data['entries']) + 1:03d}", "finding_id": finding_id,
        "scanner": next((s["scanner"] for s in finding["sources"] if s["rule_id"] == rule_id), "unknown"),
        "rule_id": rule_id, "file": finding["file"], "snippet_sha256": finding["fingerprint"],
        "line_hint": f"{finding['start_line']}-{finding['end_line']}", "decision": "false_positive",
        "reason": reason.strip(), "approved_by": reviewer.strip(),
        "approved_at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "approval_method": "human_cli",
        "context": {"pr": report.get("pull_request", {}).get("number"), "head_sha": report.get("pull_request", {}).get("head_sha"),
                    "code": finding["evidence"][:300]},
    }
    problem = validate_entry(entry)
    if problem:
        raise ValueError(problem)
    data["entries"].append(entry)
    store.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return entry
