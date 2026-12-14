import re
from pathlib import PurePosixPath

from .normalizer import read_lines

REQUEST_RE = re.compile(r"request\.(form|args|values|json|files|data|cookies|headers|get_json)")
SQL_WORDS = r"(SELECT|INSERT|UPDATE|DELETE|REPLACE)"
SQL_FORMATTING_RE = re.compile(
    rf"(f[\"'][^\n]*?{SQL_WORDS}[^\n]*?\{{)"
    rf"|([\"'][^\n]*?{SQL_WORDS}[^\n]*?[\"']\s*%\s*[\(\w])"
    rf"|([\"'][^\n]*?{SQL_WORDS}[^\n]*?[\"']\s*\.format\()"
    rf"|([\"'][^\n]*?{SQL_WORDS}[^\n]*?[\"']\s*\+)", re.I)
PUBLIC_ENDPOINTS = {"index", "login", "register", "logout"}
PLACEHOLDER_RE = re.compile(r"(change.?me|example|placeholder|dummy|test|todo|xxx|\*{3,}|^$)", re.I)
METHOD = "static heuristics over the surrounding code (automated reasoning, not a manual confirmation)"


def is_test_path(path: str) -> bool:
    p = PurePosixPath(path)
    return "tests" in p.parts or "test" in p.parts or p.name.startswith("test_") or p.name == "conftest.py"


def function_context(lines: list, start: int) -> dict:
    idx = min(max(start - 1, 0), max(len(lines) - 1, 0))
    def_idx = next((i for i in range(idx, -1, -1) if re.match(r"^\s*(async\s+)?def\s", lines[i])), None)
    if def_idx is None:
        lo, hi = max(0, idx - 6), min(len(lines), idx + 7)
        return {"text": "\n".join(lines[lo:hi]), "span": (lo + 1, hi), "name": "", "decorators": ""}
    indent = len(lines[def_idx]) - len(lines[def_idx].lstrip())
    top = def_idx
    while top > 0 and lines[top - 1].lstrip().startswith("@"):
        top -= 1
    end = len(lines)
    for j in range(def_idx + 1, min(len(lines), def_idx + 200)):
        if lines[j].strip() and (len(lines[j]) - len(lines[j].lstrip())) <= indent:
            end = j
            break
    name = re.match(r"^\s*(?:async\s+)?def\s+(\w+)", lines[def_idx]).group(1)
    return {"text": "\n".join(lines[top:end]), "span": (top + 1, end), "name": name,
            "decorators": "\n".join(lines[top:def_idx])}


def _set(f, verdict, reasoning, evidence_found=False, route=False, span=None):
    f.validation = {"verdict": verdict, "reasoning": reasoning, "method": METHOD,
                    "evidence_found": evidence_found, "route_reachable": route,
                    "context_lines": list(span) if span else []}


def validate(f, repo: str) -> None:
    lines = read_lines(repo, f.file)
    if f.category == "vulnerable_dependency":
        _set(f, "actionable",
             "pip-audit matched the pinned version in the requirements file to a published advisory, so the package IS affected. "
             "Whether the vulnerable code path is reachable in CyberRange still needs a human to read the advisory.",
             evidence_found=True)
        return
    if not lines or not f.evidence:
        _set(f, "insufficient_evidence", "The source file or flagged lines could not be read, so no context is available.")
        return
    ctx = function_context(lines, f.start_line)
    fn, ev = ctx["text"], f.evidence
    route = bool(re.search(r"\.route\(", ctx["decorators"]))
    tainted = bool(REQUEST_RE.search(fn))
    cat = f.category

    if is_test_path(f.file):
        _set(f, "likely_false_positive", "The code is in a test file and is not part of the deployed application.",
             route=False, span=ctx["span"])
        return

    if cat == "sql_injection":
        if SQL_FORMATTING_RE.search(fn) and tainted:
            _set(f, "actionable", "The SQL text is built by string formatting and the same function reads request data "
                 "(request.form/args/...), so attacker-controlled input can reach the query.", True, route, ctx["span"])
        elif SQL_FORMATTING_RE.search(fn):
            _set(f, "needs_human_review", "SQL is built by string formatting, but no request-derived value is visible in this function. "
                 "A human should trace the callers to see where the interpolated value comes from.", False, route, ctx["span"])
        elif "?" in fn:
            _set(f, "likely_false_positive", "The statement uses '?' placeholders and no string formatting of SQL text was found in the function.",
                 False, route, ctx["span"])
        else:
            _set(f, "needs_human_review", "Could not tell whether the query is parameterised.", False, route, ctx["span"])

    elif cat == "xss_template_injection":
        if re.search(r"Markup\(\s*render_template_string\(", ev):
            _set(f, "needs_human_review", "Markup() wraps the output of render_template_string(). That is safe only if the template string "
                 "is a constant and all user data is passed as variables - check every caller of this helper.", False, route, ctx["span"])
        elif re.search(r"render_template_string\(\s*[rbu]?[\"']", ev) and not re.search(r"render_template_string\(\s*f[\"']", ev):
            _set(f, "likely_false_positive", "The template argument is a string literal, so user data cannot alter the template source.",
                 False, route, ctx["span"])
        elif tainted and re.search(r"(f[\"'].*\{)|(\+\s*request)|(%\s*request)", fn):
            _set(f, "actionable", "A template/HTML string is built from request data and then rendered or marked safe.", True, route, ctx["span"])
        else:
            _set(f, "needs_human_review", "The template/markup value is a variable; no request data is visible in this function. "
                 "Trace where the string is assembled to rule out user-controlled content.", False, route, ctx["span"])

    elif cat == "path_traversal":
        sanitised = re.search(r"secure_filename\(", fn)
        safe_dir = re.search(r"send_from_directory\(|safe_join\(", fn)
        random_name = re.search(r"token_hex\(|uuid", fn)
        if safe_dir or (sanitised and random_name):
            _set(f, "likely_false_positive", "The function sanitises the filename (secure_filename / safe_join / send_from_directory or a "
                 "generated random name), so a client-supplied path cannot escape the target directory.", True, route, ctx["span"])
        elif tainted or re.search(r"def \w+\([^)]*(filename|path|name)", fn):
            _set(f, "actionable", "A client-controlled value (request data or a route parameter) reaches a filesystem call and no "
                 "sanitisation (secure_filename/safe_join/send_from_directory) was found in the function.", True, route, ctx["span"])
        else:
            _set(f, "needs_human_review", "A dynamic path is used but its origin is not visible in this function.", False, route, ctx["span"])

    elif cat == "insecure_config":
        if re.search(r"debug\s*=\s*True", ev):
            _set(f, "actionable", "debug=True is hard-coded, which enables the Werkzeug interactive debugger.", True, route, ctx["span"])
        elif "debug" in ev and "environ" in ev:
            _set(f, "likely_false_positive", "Debug mode is controlled by an environment variable rather than hard-coded on.", True, route, ctx["span"])
        else:
            _set(f, "needs_human_review", "Configuration value flagged; confirm it is not insecure in production.", False, route, ctx["span"])

    elif cat == "hardcoded_secret":
        m = re.search(r"[\"']([^\"']*)[\"']", ev)
        value = m.group(1) if m else ""
        if "environ" in ev or "getenv" in ev:
            _set(f, "likely_false_positive", "The value is read from the environment.", True, route, ctx["span"])
        elif PLACEHOLDER_RE.search(value):
            _set(f, "needs_human_review", "The literal looks like a placeholder/default, which may still be used in production if the real value is missing.", False, route, ctx["span"])
        else:
            _set(f, "actionable", "A literal that looks like a real credential/secret is assigned in source code.", True, route, ctx["span"])

    elif cat == "command_injection":
        if re.search(r"shell\s*=\s*True", ev + fn):
            _set(f, "actionable", "A command is run with shell=True; any interpolated input is interpreted by the shell.", True, route, ctx["span"])
        else:
            _set(f, "needs_human_review", "A subprocess is started without shell=True; check that every argument is fixed or validated.", False, route, ctx["span"])

    elif cat == "missing_auth":
        if ctx["name"] in PUBLIC_ENDPOINTS:
            _set(f, "needs_human_review", f"'{ctx['name']}' is typically a public endpoint (login/registration/redirect). "
                 "Confirm it is intentionally unauthenticated.", False, True, ctx["span"])
        elif re.search(r"\b(db\(\)|execute\(|session\[)", fn):
            _set(f, "actionable", f"Route '{ctx['name']}' accesses the database or session but has no @login_required/@role_required.", True, True, ctx["span"])
        else:
            _set(f, "needs_human_review", "Route has no auth decorator; it does not obviously touch sensitive data.", False, True, ctx["span"])

    elif cat == "code_quality":
        _set(f, "needs_human_review", "Low-risk construct; matters only if it replaces a real security check.", False, route, ctx["span"])

    else:
        _set(f, "needs_human_review", "No category-specific validation rule exists for this finding; a human must assess it.", False, route, ctx["span"])
