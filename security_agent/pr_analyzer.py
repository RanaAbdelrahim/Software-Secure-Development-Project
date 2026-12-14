import re
import subprocess
from pathlib import PurePosixPath

from .config import ChangedFile, SUPPORTED_SOURCE_SUFFIXES

HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


def git_diff(repo_path: str, base: str, head: str, timeout: int = 60) -> str:
    cmd = ["git", "-C", repo_path, "diff", "--unified=0", "--no-color", "--no-ext-diff",
           "--find-renames", f"{base}...{head}"]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if proc.returncode != 0:
        raise RuntimeError(f"git diff failed: {proc.stderr.strip()[:300]}")
    return proc.stdout


def git_rev(repo_path: str, ref: str) -> str:
    proc = subprocess.run(["git", "-C", repo_path, "rev-parse", ref], capture_output=True, text=True, timeout=20)
    return proc.stdout.strip() if proc.returncode == 0 else ""


def _clean(path: str) -> str:
    path = path.strip()
    if path.startswith(('a/', 'b/')):
        path = path[2:]
    return path.strip('"')


def _to_ranges(numbers: list) -> list:
    ranges = []
    for n in numbers:
        if ranges and n == ranges[-1][1] + 1:
            ranges[-1] = (ranges[-1][0], n)
        else:
            ranges.append((n, n))
    return ranges


def parse_unified_diff(diff_text: str) -> list:
    files, current, added, new_line, in_hunk = [], None, [], 0, False

    def close():
        if current is not None:
            current.added_ranges = _to_ranges(added)
            files.append(current)

    for line in (diff_text or "").splitlines():
        if line.startswith("diff --git "):
            close()
            parts = line[len("diff --git "):].split(" b/", 1)
            new_path = _clean(parts[1]) if len(parts) == 2 else _clean(parts[0])
            current, added, in_hunk = ChangedFile(path=new_path, status="modified"), [], False
            continue
        if current is None:
            continue
        m = HUNK_RE.match(line)
        if m:
            new_line, in_hunk = int(m.group(1)), True
        elif in_hunk and line.startswith("+"):
            added.append(new_line)
            new_line += 1
        elif in_hunk and line.startswith("-"):
            pass
        elif in_hunk and line.startswith(" "):
            new_line += 1
        elif in_hunk and line.startswith("\\"):
            pass
        elif line.startswith("new file mode"):
            current.status = "added"
        elif line.startswith("deleted file mode"):
            current.status = "deleted"
        elif line.startswith("rename from "):
            current.status, current.old_path = "renamed", line[len("rename from "):].strip()
        elif line.startswith("rename to "):
            current.path = line[len("rename to "):].strip()
        elif line.startswith("Binary files") or line.startswith("GIT binary patch"):
            current.is_binary = True
        elif line.startswith("+++ "):
            target = line[4:].strip()
            if target != "/dev/null":
                current.path = _clean(target)
    close()
    return files


def decide_scannable(files: list) -> list:
    for f in files:
        suffix = PurePosixPath(f.path).suffix.lower()
        if f.status == "deleted":
            f.skip_reason = "file deleted in PR (nothing to scan)"
        elif f.is_binary:
            f.skip_reason = "binary file (not scannable)"
        elif suffix not in SUPPORTED_SOURCE_SUFFIXES:
            f.skip_reason = f"unsupported file type '{suffix or 'none'}' for source scanners"
        else:
            f.scanned = True
    return files


def line_in_ranges(start: int, end: int, ranges: list) -> bool:
    return any(start <= r_end and end >= r_start for r_start, r_end in ranges)


def attribute_finding(file_path: str, start: int, end: int, changed: dict) -> str:
    cf = changed.get(file_path)
    if cf is None or not start:
        return "not_line_attributable"
    if cf.status == "added" or line_in_ranges(start, end or start, cf.added_ranges):
        return "new_in_pr"
    return "existing_in_modified_file"
