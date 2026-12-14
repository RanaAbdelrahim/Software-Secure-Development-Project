from .config import SEVERITIES, CONFIDENCES

INJECTION_CLASSES = {"sql_injection", "command_injection", "deserialization"}
HIGH_IMPACT_CLASSES = INJECTION_CLASSES | {"path_traversal", "xss_template_injection"}


def _cap(level: str, ceiling: str) -> str:
    return SEVERITIES[min(SEVERITIES.index(level), SEVERITIES.index(ceiling))]


def _raise(levels: list, level: str, steps: int = 1) -> str:
    return levels[min(levels.index(level) + steps, len(levels) - 1)]


def assign(f, is_test_file: bool = False) -> None:
    verdict = f.validation.get("verdict", "needs_human_review")
    reachable = f.validation.get("route_reachable", False)
    sev, why = f.severity, [f"scanner-reported severity {f.severity}"]
    conf, cwhy = f.confidence, [f"scanner-reported confidence {f.confidence}"]

    if len(f.scanners) >= 2:
        conf = _raise(CONFIDENCES, conf)
        cwhy.append(f"corroborated by {len(f.scanners)} independent scanners ({', '.join(f.scanners)}) -> confidence raised")

    if is_test_file:
        sev, conf = "Informational", "Low"
        why.append("code is in a test file and not shipped -> Informational")
    elif verdict == "likely_false_positive":
        sev, conf = _cap(sev, "Low"), "Low"
        why.append("contextual validation judged this a likely false positive -> capped at Low")
        cwhy.append("validation found evidence against exploitability")
    elif verdict == "insufficient_evidence":
        sev, conf = _cap(sev, "Medium"), "Low"
        why.append("not enough code context to judge -> capped at Medium")
        cwhy.append("insufficient evidence")
    elif verdict == "needs_human_review":
        sev, conf = _cap(sev, "High"), _cap_conf(conf, "Medium")
        why.append("exploitability not confirmed automatically -> never above High until a human confirms")
        cwhy.append("heuristics could not confirm exploitability -> confidence capped at Medium")
    else:
        if f.category in HIGH_IMPACT_CLASSES and SEVERITIES.index(sev) < SEVERITIES.index("High"):
            sev = "High"
            why.append(f"validated {f.category.replace('_', ' ')} with a confirmed code path -> raised to High")
        if f.category in INJECTION_CLASSES and reachable and len(f.scanners) >= 2:
            sev = "Critical"
            why.append("injection reachable from an HTTP route and confirmed by two scanners -> Critical")
        conf = _raise(CONFIDENCES, conf) if f.validation.get("evidence_found") else conf
        if f.validation.get("evidence_found"):
            cwhy.append("validator found supporting evidence in the surrounding code -> confidence raised")
    if f.attribution != "new_in_pr":
        why.append(f"attribution is '{f.attribution}' (not on a line added by this PR); severity unchanged, flagged for context")
    f.severity, f.confidence = sev, conf
    f.severity_rationale = "; ".join(why)
    f.confidence_rationale = "; ".join(cwhy)


def _cap_conf(level: str, ceiling: str) -> str:
    return CONFIDENCES[min(CONFIDENCES.index(level), CONFIDENCES.index(ceiling))]
