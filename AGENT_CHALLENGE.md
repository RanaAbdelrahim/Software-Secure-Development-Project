# Secure Code Review Agent Challenge

**Task:** build an AI-assisted security review agent that analyses GitHub Pull Requests (PRs) for the CyberRange Flask application. It should help reviewers identify, validate and prioritise security issues - **not replace human review**.

**What "AI-assisted" means here :** the agent combines real scanners with rule-based reasoning (heuristics over code context, explainable STRIDE/severity rules). **No LLM or external AI API is integrated** - the assignment makes that optional, and the agent needs no API key. An LLM could be added as an extra optional step in `validator.py`, but that was not built and is not claimed.

## Architecture

```
GitHub PR event / local git refs
        |
  pr_analyzer.py   git diff base...head  ->  changed files + added line ranges
        |
  scanner.py       Bandit, Semgrep (local rules), pip-audit  -> raw JSON + status/version/errors
        |
  normalizer.py    -> common Finding objects (reads code snippets from the source files)
        |
  correlator.py    merge duplicates/related results (keeps every original scanner reference)
        |
  validator.py     context check -> actionable | likely_false_positive | needs_human_review | insufficient_evidence
  stride_mapper.py reasoned STRIDE mapping          severity.py  severity + confidence (separate, with rationale)
        |
  false_positives.py   apply HUMAN-approved, narrowly scoped suppressions
        |
  report_generator.py  security_reports/report.md + report.json        main.py = CLI
```
Modules read the repository only; nothing in `security_agent/` writes to source files. The single file it can write besides the reports is `false_positives.json`, and only through the human-only `approve-fp` command.

## Requirement-by-requirement answers

| Requirement (from the assignment) | How it is met | Where / evidence |
|---|---|---|
| Review only files and lines changed in the PR | Parses `git diff --unified=0 base...head` (or a diff file / GitHub API diff). Only added/modified/renamed `.py` files are scanned; findings are tagged `new_in_pr`, `existing_in_modified_file` or `not_line_attributable`. Deleted, binary and non-Python files are listed as *not scanned* with a reason. | `pr_analyzer.py`; tests `test_diff_parsing_*`, `test_only_changed_python_files_*`, `test_attribution_*`. Limitation: Bandit/Semgrep analyse whole files, so line filtering happens after the scan. |
| Run at least two security scanners | Bandit and Semgrep on every run; pip-audit when a requirements file changes. All three were executed. Versions recorded. | `scanner.py`; `security_reports/report.json` -> `scanners` (bandit 1.9.4, semgrep 1.189.0, pip-audit 2.10.1) |
| Normalise results into a common format; correlate duplicate/related findings | Each tool's JSON becomes a `Finding`. Merge rule: same file + same vulnerability class + overlapping/adjacent lines (<=2); dependencies only by same advisory ID. The demo run went from 23 raw results to 12 findings; the critical SQL injection merges Bandit B608 + two Semgrep rules. | `normalizer.py`, `correlator.py`; tests `test_duplicate_results_*`, `test_unrelated_findings_*`, `test_dependency_findings_*` |
| Validate with code context; actionable vs likely false positive | Reads the enclosing function and applies per-category checks (e.g. SQL built by formatting + `request.*` in same function -> *actionable*; `?` placeholders -> *likely false positive*; `secure_filename` + random name -> *likely false positive*). Wording is "indicates", never "exploitable"; the report states validation is automated, not manual confirmation. | `validator.py`; tests `test_validator_*` |
| Map validated findings to STRIDE and explain | Base mapping per category with a written reason for each letter, plus context additions (login code adds Spoofing; role handling adds Elevation). Dependencies are mapped from the advisory text, with a flagged placeholder when the text gives no impact. | `stride_mapper.py`; tests `test_stride_*` |
| Assign severity and confidence with evidence | Separate scales. Severity starts from the scanner rating then moves with the validation verdict; Critical needs actionable + route-reachable + two scanners; likely false positives are capped at Low; test files are Informational. Every change is written to `severity_rationale` / `confidence_rationale`. | `severity.py`; test `test_severity_*` |
| Keep a record of reviewed false positives; human-approved; appropriately scoped | `security_agent/false_positives.json`. An entry = one file + one rule + hash of the exact code, with approver, reason, timestamp, context. Wildcards, automation-like approver names, missing reasons and expired entries are rejected. `approve-fp` refuses to run in CI. The review run never writes the file; and in CI the file is read from the trusted base commit, so a PR cannot add its own suppressions. | `false_positives.py`; tests `test_approved_false_positive_suppresses_only_exact_scope`, `test_invalid_or_automated_approvals_*`, `test_approve_requires_human_context_and_refuses_in_ci`, `test_expired_entry_*` |
| Handle scanner errors / unavailable tools; report what was not scanned | Missing executable, timeout, crash exit codes, invalid JSON, unparsable file notes, unavailable diff and failed report writes are each handled and recorded. Any such failure sets `review.status = incomplete` with reasons, a banner in the Markdown, and a `not_scanned` list. Missing GitHub metadata is only a warning (scan unaffected). | `scanner.py`, `main.py`; tests `test_missing_scanner_*`, `test_scanner_timeout_*`, `test_invalid_scanner_output_*`, `test_scanner_crash_*`, `test_failed_scanner_makes_report_incomplete`, `test_diff_unavailable_*`, `test_report_write_failure_*` |
| Generate Markdown and JSON reports | `security_reports/report.md` and `report.json` (schema_version 1.0). Informational likely-false-positives are collapsed in the Markdown but kept in the JSON. | `report_generator.py`; tests `test_json_report_*`, `test_markdown_report_*`. Real example: `security_reports/` |
| Integrate with GitHub Actions; upload artifact; optional PR comment | `.github/workflows/security-review.yml`: runs on `pull_request` (opened/synchronize/reopened), job summary, `security-reports` artifact, optional sticky PR comment for same-repo PRs. Passes `actionlint`. Results of each run appear in the Actions tab. | workflow file; `actionlint` clean |
| Require human review; never modify/commit/merge | The agent only reads and writes reports. The workflow has no approve/merge/commit step; `human_review.required` is always true in the JSON; merging stays under branch protection with required human reviewers. | `test_agent_never_modifies_source_files`; workflow `permissions` |

### Each finding contains (all present in `report.json`)
Finding ID and title; file and line numbers; severity and confidence (with rationales); category and STRIDE mapping (with reasons); evidence and explanation; potential impact; recommended remediation; human-review status (`pending_human_review` or `suppressed_false_positive_human_approved`); plus validation verdict/reasoning, attribution and every original scanner reference.

## Deliverables checklist

| Deliverable | Status |
|---|---|
| `security_agent/` implementation | Done; 39 unit/integration tests pass |
| `.github/workflows/security-review.yml` | Done, actionlint-clean |
| `security_reports/` generated reports | Real run on a local demo change (see `security_reports/README.md`) |
| This file | Done |
| README with setup, execution, limitations, reviewer guide | Done |

## Known limitations
- Heuristic validation, not data-flow analysis across files; can be wrong in both directions.
- Whole-file scanners: pre-existing issues in touched files appear as `existing_in_modified_file`.
- Only Python files are source-scanned; Jinja templates/YAML/JS are not.
- pip-audit needs network and only runs when requirements change (use `--force-deps` otherwise).
- Semgrep rules are local and CyberRange-specific; coverage of other patterns is limited. A Semgrep registry config can be added with `--semgrep-config p/python`.
- In-memory scan only; no historical trend or per-line suppression comments.
- The false-positive process depends on humans reviewing `false_positives.json` changes in a PR (use CODEOWNERS).
- First-PR bootstrap: the PR that *adds* the workflow cannot be reviewed by it, because the trusted base commit does not contain the agent yet.
