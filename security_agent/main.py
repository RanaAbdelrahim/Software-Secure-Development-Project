import argparse
import os
import sys

from . import __version__, false_positives, normalizer, correlator, severity, validator
from .config import DEFAULT_OUTPUT_DIR, SEVERITIES, FALSE_POSITIVE_FILE
from .github_client import GitHubUnavailable, fetch_pr_diff, fetch_pr_metadata
from .pr_analyzer import attribute_finding, decide_scannable, git_diff, git_rev, parse_unified_diff
from .report_generator import build_report, write_reports
from .scanner import run_all
from .stride_mapper import map_stride


def obtain_diff(args, errors: list):
    if args.diff_file:
        try:
            return open(args.diff_file, encoding="utf-8").read(), f"diff file {args.diff_file}"
        except OSError as exc:
            errors.append(f"cannot read diff file: {exc}")
    else:
        try:
            return git_diff(args.repo, args.base, args.head), f"git diff {args.base}...{args.head}"
        except Exception as exc:
            errors.append(f"local git diff failed: {exc}")
    if args.pr_number and args.github_repo:
        try:
            return fetch_pr_diff(args.github_repo, args.pr_number), "GitHub API"
        except GitHubUnavailable as exc:
            errors.append(str(exc))
    errors.append("the PR diff could not be retrieved, so NOTHING was analysed")
    return None, "unavailable"


def run_review(args) -> dict:
    errors, warnings = [], []
    pr = {"repository": args.github_repo, "number": args.pr_number, "title": args.pr_title, "author": None, "url": None,
          "base_ref": args.base, "head_ref": args.head, "base_sha": git_rev(args.repo, args.base) or None,
          "head_sha": git_rev(args.repo, args.head) or None}
    source = "local arguments"
    if args.pr_number and args.github_repo:
        try:
            pr.update({k: v for k, v in fetch_pr_metadata(args.github_repo, args.pr_number).items() if v})
            source = "GitHub API + local git"
        except GitHubUnavailable as exc:
            warnings.append(f"PR metadata unavailable ({exc}); using local arguments only (scan itself is unaffected)")
    head_now = git_rev(args.repo, "HEAD")
    if pr.get("head_sha") and head_now and head_now != pr["head_sha"]:
        errors.append(f"working tree is at {head_now[:10]}, not at PR head {pr['head_sha'][:10]}; scanners read the working tree")

    diff_text, diff_source = obtain_diff(args, errors)
    source = f"{source}; diff from {diff_source}"
    changed = decide_scannable(parse_unified_diff(diff_text or ""))
    by_path = {c.path: c for c in changed}

    only = [s.strip() for s in args.scanners.split(",")] if args.scanners else None
    runs = run_all(args.repo, changed, only=only, force_deps=args.force_deps, semgrep_extra=args.semgrep_config) if diff_text is not None else []

    raw = []
    for run in runs:
        try:
            raw += normalizer.normalize(run, args.repo)
        except Exception as exc:
            run.status, run.error = "failed", f"could not parse {run.name} output: {exc}"
    merged = correlator.correlate(raw, args.repo)
    for f in merged:
        f.attribution = attribute_finding(f.file, f.start_line, f.end_line, by_path)
        try:
            validator.validate(f, args.repo)
        except Exception as exc:
            f.validation = {"verdict": "insufficient_evidence", "reasoning": f"validation error: {exc}", "method": "n/a",
                            "evidence_found": False, "route_reachable": False, "context_lines": []}
        f.stride = map_stride(f)
        severity.assign(f, is_test_file=validator.is_test_path(f.file))
    entries, fp_warnings = false_positives.load_store(args.fp_file)
    active, suppressed = false_positives.apply(merged, entries)
    return build_report(pr=pr, changed=changed, runs=runs, active=active, suppressed=suppressed, raw_count=len(raw),
                        correlated_count=len(merged), errors=errors, warnings=warnings, fp_warnings=fp_warnings, metadata_source=source)


def gate_exit_code(report: dict, fail_on: str) -> int:
    if fail_on == "none":
        return 0
    floor = SEVERITIES.index(fail_on.capitalize())
    for f in report["findings"]:
        if (f["attribution"] == "new_in_pr" and f["validation"].get("verdict") in ("actionable", "needs_human_review")
                and SEVERITIES.index(f["severity"]) >= floor):
            return 1
    return 0


def cmd_review(args) -> int:
    report = run_review(args)
    write_errors = write_reports(report, args.output_dir)
    if write_errors:
        print("REPORT WRITE PROBLEMS:\n" + "\n".join(write_errors), file=sys.stderr)
        import json
        print(json.dumps(report, indent=2))
    status = report["review"]["status"].upper()
    print(f"[security-agent] review {status}: {report['summary']['active_findings']} active finding(s), "
          f"{len(report['changed_files'])} changed file(s); reports in {args.output_dir}/")
    for reason in report["review"]["incomplete_reasons"]:
        print(f"[security-agent] INCOMPLETE: {reason}", file=sys.stderr)
    return 3 if write_errors else gate_exit_code(report, args.fail_on)


def cmd_approve(args) -> int:
    try:
        entry = false_positives.approve(args.report, args.finding, args.rule, args.reviewer, args.reason, args.fp_file)
    except (PermissionError, KeyError, ValueError, OSError) as exc:
        print(f"[security-agent] approval refused: {exc}", file=sys.stderr)
        return 2
    print(f"[security-agent] recorded {entry['id']} (approved by {entry['approved_by']}). Commit {args.fp_file} in a PR so a second human can review it.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="security_agent", description="Advisory PR security review agent (never modifies code).")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="command", required=True)
    r = sub.add_parser("review", help="analyse a pull request")
    r.add_argument("--repo", default=".", help="path to the git checkout (default: .)")
    r.add_argument("--base", default="origin/main", help="base ref/sha of the PR")
    r.add_argument("--head", default="HEAD", help="head ref/sha of the PR")
    r.add_argument("--diff-file", help="use this unified diff instead of running git diff")
    r.add_argument("--pr-number", type=int)
    r.add_argument("--pr-title", default="")
    r.add_argument("--github-repo", help="owner/name, used for optional GitHub API lookups")
    r.add_argument("--scanners", default="", help="comma list, default bandit,semgrep,pip-audit")
    r.add_argument("--force-deps", action="store_true", help="run pip-audit even if no requirements file changed")
    r.add_argument("--semgrep-config", default="", help="extra Semgrep config, e.g. p/python (needs network)")
    r.add_argument("--output-dir", default=DEFAULT_OUTPUT_DIR)
    r.add_argument("--fp-file", default=str(FALSE_POSITIVE_FILE))
    r.add_argument("--fail-on", choices=["none", "medium", "high", "critical"], default="none",
                   help="exit 1 if a NEW unsuppressed finding at/above this severity exists (default: advisory only)")
    r.set_defaults(func=cmd_review)
    a = sub.add_parser("approve-fp", help="HUMAN action: record a reviewed false positive")
    a.add_argument("--report", default=f"{DEFAULT_OUTPUT_DIR}/report.json")
    a.add_argument("--finding", required=True)
    a.add_argument("--rule", required=True, help="the single scanner rule id the suppression applies to")
    a.add_argument("--reviewer", required=True, help="your name (automation names are rejected)")
    a.add_argument("--reason", required=True)
    a.add_argument("--fp-file", default=str(FALSE_POSITIVE_FILE))
    a.set_defaults(func=cmd_approve)
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
