import re

BASE = {
    "sql_injection": [("Tampering", "Attacker-controlled SQL can INSERT/UPDATE/DELETE data the application never intended to change."),
                      ("Information Disclosure", "UNION/blind queries can read other tables (password hashes, flag hashes, personal data).")],
    "command_injection": [("Tampering", "Arbitrary commands can modify files and system state."),
                          ("Elevation of Privilege", "Code runs with the privileges of the web-server process, beyond what the user should have."),
                          ("Information Disclosure", "Commands can read secrets and files on the server.")],
    "xss_template_injection": [("Spoofing", "Injected script runs as the victim and can act with the victim's session."),
                               ("Information Disclosure", "Script or template expressions can read page data, cookies or server configuration."),
                               ("Tampering", "Injected markup can change what the victim sees or does on the page.")],
    "path_traversal": [("Information Disclosure", "Files outside the intended directory (database, source, secrets) can be read."),
                       ("Tampering", "Writable paths allow files to be created or overwritten outside the upload folder.")],
    "hardcoded_secret": [("Spoofing", "Anyone who knows the secret can forge sessions/tokens or authenticate as another identity."),
                         ("Information Disclosure", "The secret itself is exposed to everyone with repository access.")],
    "insecure_config": [("Elevation of Privilege", "Debug/consoles or weak settings can hand an attacker code execution or admin-like control."),
                        ("Information Disclosure", "Debug pages and verbose errors leak source code and internals.")],
    "weak_crypto": [("Information Disclosure", "Weak algorithms or predictable randomness make protected data or tokens recoverable/guessable."),
                    ("Spoofing", "Predictable tokens let an attacker impersonate another user.")],
    "deserialization": [("Tampering", "Crafted serialized data changes application state or objects."),
                        ("Elevation of Privilege", "Unsafe deserialisation commonly leads to code execution on the server.")],
    "missing_auth": [("Elevation of Privilege", "Callers reach functionality without proving they are allowed to use it."),
                     ("Information Disclosure", "Unauthenticated access may expose data meant for signed-in users.")],
    "ssrf": [("Information Disclosure", "The server can be steered to read internal services and metadata endpoints."),
             ("Tampering", "Internal services reachable from the server can be called with attacker-chosen requests.")],
    "code_quality": [("Tampering", "Low direct impact: only relevant if the flagged construct hides a real security check (e.g. assert removed with -O).")],
    "other": [("Information Disclosure", "No specific category was recognised; Information Disclosure is a conservative placeholder pending human review.")],
}

DEPENDENCY_KEYWORDS = [
    (r"denial|dos\b|resource exhaustion|crash|hang", "Denial of Service", "The advisory describes a denial-of-service condition."),
    (r"disclos|leak|expos|read (arbitrary )?file|traversal", "Information Disclosure", "The advisory describes data exposure."),
    (r"execut|rce\b|injection|deserializ", "Elevation of Privilege", "The advisory describes code execution or injection."),
    (r"spoof|forg|bypass|authenticat", "Spoofing", "The advisory describes authentication/identity bypass."),
    (r"tamper|modif|overwrite|poison", "Tampering", "The advisory describes unauthorised modification."),
]


def map_stride(f) -> list:
    text = f"{f.evidence}\n{f.explanation}".lower()
    out = []
    if f.category == "vulnerable_dependency":
        for pattern, cat, why in DEPENDENCY_KEYWORDS:
            if re.search(pattern, text):
                out.append({"category": cat, "reason": why})
        if not out:
            out.append({"category": "Information Disclosure",
                        "reason": "The advisory text does not state the impact; Information Disclosure is a placeholder - a human must read the advisory."})
        return out
    for cat, why in BASE.get(f.category, BASE["other"]):
        out.append({"category": cat, "reason": why})
    have = {o["category"] for o in out}

    def add(cat, why):
        if cat not in have:
            out.append({"category": cat, "reason": why}); have.add(cat)

    if re.search(r"\b(login|password|session|user_id|identity)\b", text) and f.category in ("sql_injection", "insecure_config", "hardcoded_secret"):
        add("Spoofing", "The flagged code is part of authentication/session handling, so exploitation can lead to acting as another user.")
    if re.search(r"\b(role|admin|is_admin|privilege)\b", text) and f.category in ("sql_injection", "missing_auth", "xss_template_injection"):
        add("Elevation of Privilege", "The flagged code touches roles/admin functionality, so exploitation can grant higher privileges.")
    return out
