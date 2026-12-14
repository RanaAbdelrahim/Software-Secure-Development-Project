# CyberRange - CTF platform: Product Security Review

A Flask CTF platform (players, teams, flags, scoring, challenge authoring) that started as a **deliberately vulnerable** teaching app.
This repository now contains: the security assessment, the fixes with regression tests, a threat model, and an advisory **Security Review Agent** for pull requests.

> Run locally only. Never deploy to the internet without HTTPS, a real `SECRET_KEY` and a production WSGI server.
| Document | What it is |
|---|---|
| `docs/FINDINGS_REPORT.md` | 10 primary findings (5 in-course + 5 outside) + 6 secondary, each with repro, STRIDE, severity, evidence, fix, test |
| `docs/THREAT_MODEL.md` | Assets, Level-1 DFD (Mermaid), STRIDE table, Microsoft Threat Modeling Tool spec |
| `AGENT_CHALLENGE.md` | Requirement-by-requirement answers for the review agent |
| `evidence/` | Raw pytest output before/after each fix |
| `security_reports/` | Example agent report (real scanner run on a local demo change) |

## 1-3. Overview, architecture, stack
Single-file Flask app (`app.py`): cookie sessions, SQLite (`instance/cyberrange.sqlite`, auto-created and seeded), uploads in `instance/uploads`, pages rendered with Jinja strings. Roles: `player`, `author`, `admin`.
Stack: Python 3.12, Flask 3.1.3, Werkzeug 3.1.9, pytest 9.0.3; agent scanners Bandit, Semgrep, pip-audit.

## 4-6. Install, configure, run
```bash
python -m venv .venv && source .venv/bin/activate     # Windows: .venv\Scripts\activate
pip install -r requirements.txt                        # add -r requirements-security.txt for the scanners
export SECRET_KEY="$(python -c 'import secrets;print(secrets.token_hex(32))')"   # keeps sessions valid across restarts
python app.py                                          # http://127.0.0.1:5000
```
Environment variables: `SECRET_KEY` (random per start if unset), `FLASK_DEBUG=1` (opt-in debugger, never in production), `COOKIE_SECURE=1` (behind HTTPS).
Demo accounts (README only, no longer shown on the login page): admin `AdminPass!2026`, maya/omar `...Pass!2026` (players), sara (author).

## 7. Tests
```bash
pip install -r requirements.txt -r requirements-security.txt
pytest -v          # 52 application/regression tests + 39 security-agent tests
```

## 8. Threat modelling
See `docs/THREAT_MODEL.md`. The Microsoft Threat Modeling Tool model (`.tm7`) is **not included** - it can only be made with the Windows tool; the document gives the exact build steps and a pre-reviewed accept/reject list to compare against the real output.

## 9. Findings summary
| ID | Finding | Severity | Course |
|---|---|---|---|
| F-001 | SQL injection (login auth bypass, search) | Critical | in |
| F-002 | Privilege escalation via `/profile` role field | High | in |
| F-003 | Path traversal (download + upload name) | High | in |
| F-004 | Stored/reflected XSS + template injection | High | in |
| F-005 | Broken access control (unpublished challenges, flag hash API) | Medium | in |
| F-006 | No CSRF protection | Medium | outside |
| F-007 | Duplicate scoring / race (business logic) | High | outside |
| F-008 | No rate limiting (login, flags) | Medium | outside |
| F-009 | IDOR on team activity + cleartext flags | High | outside |
| F-010 | Unrestricted file upload | Medium | outside |
| S-01..S-06 | Template injection (same sink as F-004), misconfiguration, session handling, team join, seeding race, vulnerable dependencies | see report | - |

All ten were reproduced by exploit tests on the untouched baseline (`39 failed, 12 passed` for the whole exploit suite; the 12 passes are "feature still works" guards) and pass after the fixes.
Reading guide for the validation logs: `evidence/<ID>-before.txt` (fails = exploit works) vs `evidence/<ID>-after.txt`.

## 10. Running the scanners manually
```bash
bandit -r app.py security_agent
semgrep --config security_agent/semgrep_rules.yml --metrics=off app.py
pip-audit -r requirements.txt --no-deps --disable-pip
```
On the fixed code the scanners still report a few items the agent classifies as needing a human decision: `Markup(render_template_string(...))` in `page()` (safe only while templates stay constant), public routes without a login decorator (login/register/index by design), and an upload-extension flow Semgrep cannot see is allow-listed.

## 11-12. Run the Security Review Agent
```bash
# compare a PR branch with its base (the working tree must be checked out at the head):
git checkout my-feature
python -m security_agent.main review --base origin/main --head HEAD --output-dir security_reports
# from a saved diff:      --diff-file pr.diff
# fetch the diff from GitHub (needs network, optional token in GITHUB_TOKEN):  --pr-number 12 --github-repo owner/repo
# only some scanners:     --scanners bandit,semgrep      # always scan deps: --force-deps
# make CI fail on new High+: --fail-on high              # default is advisory only (exit 0)
```
The agent never edits code, commits or merges. Exit codes: 0 ok, 1 gate tripped (`--fail-on`), 3 report could not be written.

## 13. Reading the reports
`report.md` starts with **Scan status**: COMPLETE or INCOMPLETE (an incomplete scan is never a clean bill of health). Then changed files, scanner table, findings (most severe first, new-in-PR before pre-existing), suppressed false positives and limitations.
`report.json` is the same data for tools (`schema_version`, `review`, `pull_request`, `changed_files`, `scanners`, `summary`, `findings[]`, `suppressed_false_positives[]`, `not_scanned`, `limitations`, `human_review`).

Per finding: **severity** (impact if real) and **confidence** (how sure) are separate; **validation.verdict** is `actionable`, `likely_false_positive`, `needs_human_review` or `insufficient_evidence`; **attribution** tells you if the line was added by this PR. Treat verdicts as a starting point: they come from heuristics, not from exploiting anything.

Reviewer routine: read the banner -> open `actionable` + `new_in_pr` first -> confirm in the code -> comment on the PR / push a fix -> for noise, run the false-positive command below.

## 14. False-positive approval (human only)
```bash
python -m security_agent.main approve-fp --report security_reports/report.json \
   --finding SA-XXXXXXXX --rule B324 --reviewer "Your Name" \
   --reason "MD5 used only as a cache key, no security purpose"          # [unit-tested; not run on a real report]
git add security_agent/false_positives.json && git commit   # a second human reviews this change in a PR
```
Scope = one file + one rule + the hash of the exact code. If the code changes, the finding returns. Wildcards, bot-like names and short reasons are rejected; the command refuses to run in CI. In CI the file is read from the trusted base branch, so a PR cannot suppress its own findings. Recommended: add a `CODEOWNERS` entry so a named maintainer must approve edits to `security_agent/false_positives.json`.

## 15. GitHub Actions  [YAML linted with actionlint; not yet run on GitHub]
- `tests.yml`: push + PR -> installs requirements, runs `pytest -v`, read-only token.
- `security-review.yml`: PR opened/synchronize/reopened -> agent code from the trusted base commit scans the PR checkout (static analysis only, PR code never executed), uploads `security-reports` artifact, writes a job summary and (same-repo PRs only) a sticky PR comment. Permissions: `contents: read`, `pull-requests: write` (comment only). Fork PRs get a read-only token automatically. Enable branch protection with **required human reviews**; the workflow never approves or merges.
- The PR that first introduces the workflow cannot be scanned by it (the base lacks the agent).

## 16. Limitations
Heuristic validation; whole-file scanners; Python-only source scanning (templates/JS unchecked); pip-audit needs network; in-memory rate limiter works for one process only (use Redis/Flask-Limiter for several workers); no HTTPS, audit logging, password-reset or account-lockout design in this app; manual review was single-file so deployment issues (reverse proxy, TLS) are out of scope; validation used Flask's test client rather than a browser.
Not included: Microsoft TMT `.tm7` file; optional LLM step.

## 17. Security considerations
Secrets come from the environment; debug is opt-in; sessions are HttpOnly + SameSite=Lax; CSRF tokens on all POSTs; output is auto-escaped; SQL is parameterised; uploads are allow-listed, size-capped and stored under random names; flags are hashed (scrypt) and correct flags are never stored in clear. Remaining recommendations: HTTPS + `COOKIE_SECURE=1`, audit logging, password policy/lockout, a real rate-limit store, a production WSGI server.

## 18. Team contributions and Git workflow
Each member fixes two findings on their own branch, one commit per finding (fix + regression test + before/after evidence), then opens a Pull Request that another member reviews.

| Member | Name | Findings | Branch |
|---|---|---|---|
| 1 | | F-001, F-002 | `member1-F001-F002` |
| 2 | | F-003, F-004 | `member2-F003-F004` |
| 3 | | F-005, F-006 | `member3-F005-F006` |
| 4 | | F-007, F-008 | `member4-F007-F008` |
| 5 | | F-009, F-010 | `member5-F009-F010` |

Every member must be able to explain any part of the project.
