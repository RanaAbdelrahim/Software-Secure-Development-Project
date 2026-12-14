from .config import Finding, SEVERITIES, CONFIDENCES
from .normalizer import finalize, snippet

NEAR_LINES = 2


def _related(a: Finding, b: Finding) -> bool:
    if a.file != b.file or a.category != b.category:
        return False
    if a.category == "vulnerable_dependency":
        return bool(set(a.rule_ids) & set(b.rule_ids))
    if not a.start_line or not b.start_line:
        return False
    return a.start_line <= b.end_line + NEAR_LINES and b.start_line <= a.end_line + NEAR_LINES


def _merge(into: Finding, other: Finding, repo: str) -> None:
    for s in other.sources:
        if s not in into.sources:
            into.sources.append(s)
    into.scanners = sorted(set(into.scanners) | set(other.scanners))
    into.rule_ids = sorted(set(into.rule_ids) | set(other.rule_ids))
    into.cwe = sorted(set(into.cwe) | set(other.cwe))
    into.start_line = min(into.start_line, other.start_line)
    into.end_line = max(into.end_line, other.end_line)
    if SEVERITIES.index(other.severity) > SEVERITIES.index(into.severity):
        into.severity, into.title = other.severity, other.title
    if CONFIDENCES.index(other.confidence) > CONFIDENCES.index(into.confidence):
        into.confidence = other.confidence
    if other.explanation not in into.explanation:
        into.explanation += "\n" + other.explanation
    into.remediation = into.remediation or other.remediation
    if repo and into.category != "vulnerable_dependency":
        into.evidence = snippet(repo, into.file, into.start_line, into.end_line) or into.evidence


def correlate(findings: list, repo: str = "") -> list:
    groups: list = []
    for f in sorted(findings, key=lambda x: (x.file, x.start_line)):
        for g in groups:
            if _related(g, f):
                _merge(g, f, repo)
                break
        else:
            groups.append(f)
    result, seen = [], {}
    for g in groups:
        finalize(g)
        seen[g.id] = seen.get(g.id, 0) + 1
        if seen[g.id] > 1:
            g.id = f"{g.id}-{seen[g.id]}"
        result.append(g)
    return result
