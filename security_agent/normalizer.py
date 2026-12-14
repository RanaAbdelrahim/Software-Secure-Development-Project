import hashlib
import re
from pathlib import Path

from .config import Finding, ScannerRun

CATEGORY_INFO = {
    "sql_injection": ("SQL injection", "An attacker can read or modify database contents and may bypass authentication.",
                      "Use parameterised queries (placeholders such as ?) and never build SQL with f-strings, % or +."),
    "command_injection": ("OS command injection", "An attacker may execute arbitrary commands on the server.",
                          "Avoid shell=True; pass a fixed argument list and validate input against an allow-list."),
    "xss_template_injection": ("XSS / template injection", "Script runs in victims' browsers (session theft, actions as the victim) or template code runs on the server.",
                               "Keep templates constant, pass user data as template variables, and avoid |safe/Markup on untrusted data."),
    "path_traversal": ("Path traversal / unsafe file handling", "An attacker may read, overwrite or place files outside the intended directory.",
                       "Use secure_filename + send_from_directory/safe_join, allow-list extensions and store files under generated names."),
    "hardcoded_secret": ("Hard-coded secret", "Anyone with source access can forge sessions or authenticate.",
                         "Load secrets from environment variables or a secrets manager; rotate any exposed value."),
    "insecure_config": ("Insecure configuration", "Debug features or weak settings expose internals and can allow remote code execution.",
                        "Disable debug in production, read settings from the environment and set secure defaults."),
    "weak_crypto": ("Weak cryptography / randomness", "Secrets or tokens may be predictable or recoverable.",
                    "Use secrets/os.urandom and modern algorithms (scrypt/argon2/bcrypt for passwords, SHA-256+ for hashes)."),
    "deserialization": ("Unsafe deserialization", "Crafted input can lead to arbitrary code execution.",
                        "Never unpickle/yaml.load untrusted data; use JSON or yaml.safe_load."),
    "missing_auth": ("Endpoint without authentication/authorisation decorator", "Unauthenticated users may reach functionality that should be protected.",
                     "Add @login_required / @role_required, or document why the endpoint is intentionally public."),
    "ssrf": ("Server-side request forgery", "The server can be made to call internal services.",
             "Validate destination URLs against an allow-list and block internal address ranges."),
    "vulnerable_dependency": ("Vulnerable dependency", "A known vulnerability in a third-party package may be exploitable in the application.",
                              "Upgrade to a fixed version, re-run tests, and check whether the vulnerable code path is used."),
    "code_quality": ("Code-quality / low-risk observation", "Little direct security impact on its own.",
                     "Review; fix if it hides a real security check."),
    "other": ("Security-relevant pattern", "Impact depends on context.", "Review the code and apply secure-coding guidance for the pattern."),
}

CWE_TO_CATEGORY = {
    89: "sql_injection", 564: "sql_injection", 78: "command_injection", 77: "command_injection", 88: "command_injection",
    79: "xss_template_injection", 94: "xss_template_injection", 1336: "xss_template_injection", 80: "xss_template_injection",
    22: "path_traversal", 23: "path_traversal", 73: "path_traversal", 434: "path_traversal",
    798: "hardcoded_secret", 259: "hardcoded_secret", 321: "hardcoded_secret", 489: "insecure_config", 215: "insecure_config",
    16: "insecure_config", 327: "weak_crypto", 328: "weak_crypto", 330: "weak_crypto", 338: "weak_crypto",
    502: "deserialization", 306: "missing_auth", 862: "missing_auth", 285: "missing_auth", 918: "ssrf",
}
BANDIT_ID_TO_CATEGORY = {"B101": "code_quality", "B201": "insecure_config", "B608": "sql_injection", "B704": "xss_template_injection",
                         "B105": "hardcoded_secret", "B106": "hardcoded_secret", "B107": "hardcoded_secret",
                         "B311": "weak_crypto", "B324": "weak_crypto", "B301": "deserialization", "B506": "deserialization"}
SEVERITY_MAP = {"HIGH": "High", "MEDIUM": "Medium", "LOW": "Low", "ERROR": "High", "WARNING": "Medium", "INFO": "Low"}
CONF_MAP = {"HIGH": "High", "MEDIUM": "Medium", "LOW": "Low"}


def norm_path(path: str) -> str:
    p = str(path).replace("\\", "/")
    return p[2:] if p.startswith("./") else p


def read_lines(repo: str, rel: str) -> list:
    try:
        return (Path(repo) / rel).read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []


def snippet(repo: str, rel: str, start: int, end: int) -> str:
    lines = read_lines(repo, rel)
    if not lines or start < 1:
        return ""
    return "\n".join(lines[start - 1:min(end, len(lines))])


def snippet_hash(text: str) -> str:
    return hashlib.sha256(re.sub(r"\s+", " ", text or "").strip().encode()).hexdigest()


def finalize(f: Finding) -> Finding:
    f.fingerprint = snippet_hash(f.evidence)
    f.id = "SA-" + hashlib.sha256(f"{f.file}|{f.category}|{f.fingerprint}".encode()).hexdigest()[:8].upper()
    return f


def _category(cwes: list, rule_id: str, hint: str = "") -> str:
    if hint:
        return hint
    for c in cwes:
        if c in CWE_TO_CATEGORY:
            return CWE_TO_CATEGORY[c]
    return "other"


def _cwes(values) -> list:
    out = []
    for v in values if isinstance(values, list) else [values]:
        for m in re.findall(r"CWE-(\d+)", str(v)):
            out.append(int(m))
    return out


def normalize_bandit(run: ScannerRun, repo: str) -> list:
    out = []
    for r in (run.raw or {}).get("results", []):
        rule, f_ = r.get("test_id", ""), norm_path(r.get("filename", ""))
        lines = r.get("line_range") or [r.get("line_number", 0)]
        start, end = min(lines), max(lines)
        cwes = _cwes([f"CWE-{r['issue_cwe']['id']}"]) if r.get("issue_cwe") else []
        cat = BANDIT_ID_TO_CATEGORY.get(rule) or _category(cwes, rule)
        title = f"{r.get('test_name', rule).replace('_', ' ')} ({rule})"
        out.append(finalize(Finding(
            title=title, scanners=["bandit"], rule_ids=[rule], file=f_, start_line=start, end_line=end,
            severity=SEVERITY_MAP.get(r.get("issue_severity", "LOW"), "Low"),
            confidence=CONF_MAP.get(r.get("issue_confidence", "LOW"), "Low"),
            category=cat, cwe=cwes, evidence=snippet(repo, f_, start, end),
            explanation=f"Bandit {rule}: {r.get('issue_text', '')}",
            sources=[{"scanner": "bandit", "rule_id": rule, "line": r.get("line_number"), "severity": r.get("issue_severity"),
                      "confidence": r.get("issue_confidence"), "message": r.get("issue_text", ""), "more_info": r.get("more_info", "")}])))
    return out


def normalize_semgrep(run: ScannerRun, repo: str) -> list:
    out = []
    for r in (run.raw or {}).get("results", []):
        raw_id = r.get("check_id", "")
        rule = raw_id[raw_id.index("cyberrange."):] if "cyberrange." in raw_id else raw_id
        extra, meta = r.get("extra", {}), r.get("extra", {}).get("metadata", {})
        f_ = norm_path(r.get("path", ""))
        start, end = r["start"]["line"], r["end"]["line"]
        cwes = _cwes(meta.get("cwe", []))
        out.append(finalize(Finding(
            title=rule.split(".")[-1].replace("-", " ").capitalize() + f" ({rule})", scanners=["semgrep"], rule_ids=[rule],
            file=f_, start_line=start, end_line=end,
            severity=SEVERITY_MAP.get(extra.get("severity", "INFO"), "Low"),
            confidence=CONF_MAP.get(str(meta.get("confidence", "LOW")).upper(), "Low"),
            category=_category(cwes, rule), cwe=cwes, evidence=snippet(repo, f_, start, end),
            explanation=f"Semgrep {rule}: {extra.get('message', '')}",
            sources=[{"scanner": "semgrep", "rule_id": rule, "line": start, "severity": extra.get("severity"),
                      "confidence": meta.get("confidence"), "message": extra.get("message", "")}])))
    return out


def normalize_pip_audit(run: ScannerRun, repo: str) -> list:
    out = []
    for dep in (run.raw or {}).get("dependencies", []):
        req_file = dep.get("_requirements_file", "requirements.txt")
        lines = read_lines(repo, req_file)
        line_no = next((i + 1 for i, l in enumerate(lines) if re.match(rf"\s*{re.escape(dep['name'])}\s*[=<>~!]", l, re.I)), 0)
        for v in dep.get("vulns", []):
            fixes = ", ".join(v.get("fix_versions", [])) or "no fixed version published"
            aliases = ", ".join(v.get("aliases", []))
            out.append(finalize(Finding(
                title=f"Vulnerable dependency: {dep['name']} {dep.get('version', '')} ({v.get('id')})",
                scanners=["pip-audit"], rule_ids=[v.get("id", "")], file=req_file, start_line=line_no, end_line=line_no,
                severity="Medium", confidence="High", category="vulnerable_dependency",
                evidence=lines[line_no - 1] if line_no and line_no <= len(lines) else f"{dep['name']}=={dep.get('version', '')}",
                explanation=f"pip-audit: {dep['name']} {dep.get('version', '')} is affected by {v.get('id')} ({aliases}). {v.get('description', '')[:400]}",
                remediation=f"Upgrade {dep['name']} to: {fixes}.",
                sources=[{"scanner": "pip-audit", "rule_id": v.get("id"), "line": line_no, "severity": "n/a (no CVSS in pip-audit output)",
                          "confidence": "database match", "message": v.get("description", "")[:300], "fix_versions": v.get("fix_versions", [])}])))
    return out


def normalize(run: ScannerRun, repo: str) -> list:
    if run.status != "ok" or run.raw is None:
        return []
    fn = {"bandit": normalize_bandit, "semgrep": normalize_semgrep, "pip-audit": normalize_pip_audit}[run.name]
    findings = fn(run, repo)
    for f in findings:
        title, impact, fix = CATEGORY_INFO.get(f.category, CATEGORY_INFO["other"])
        f.impact = f.impact or impact
        f.remediation = f.remediation or fix
    return findings
