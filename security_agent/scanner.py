import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

from .config import ScannerRun, TIMEOUTS, SEMGREP_RULES, DEPENDENCY_FILES


def find_executable(name: str):
    found = shutil.which(name)
    if found:
        return found
    candidate = Path(sys.executable).parent / name
    return str(candidate) if candidate.exists() else None


def _run(cmd: list, timeout: int, cwd: str):
    env = dict(os.environ, SEMGREP_SEND_METRICS="off", SEMGREP_ENABLE_VERSION_CHECK="0")
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, cwd=cwd, env=env)


def _version(exe: str, package: str) -> str:
    try:
        from importlib.metadata import version
        return f"{package} {version(package)}"
    except Exception:
        pass
    try:
        env = dict(os.environ, SEMGREP_SEND_METRICS="off", SEMGREP_ENABLE_VERSION_CHECK="0")
        out = subprocess.run([exe, "--version"], capture_output=True, text=True, timeout=60, env=env)
        text = (out.stdout or out.stderr).strip().splitlines()
        return text[0] if text else ""
    except Exception:
        return ""


def _execute(run: ScannerRun, exe_name: str, build_cmd, timeout: int, repo: str, accept_codes: tuple):
    exe = find_executable(exe_name)
    if not exe:
        run.status, run.error = "not_installed", f"'{exe_name}' executable was not found on PATH"
        return run
    run.version = _version(exe, exe_name)
    cmd = build_cmd(exe)
    run.command = " ".join(cmd[:6]) + (" ..." if len(cmd) > 6 else "")
    try:
        proc = _run(cmd, timeout, repo)
    except subprocess.TimeoutExpired:
        run.status, run.error = "timeout", f"{exe_name} exceeded the {timeout}s time limit"
        return run
    except OSError as exc:
        run.status, run.error = "failed", f"could not start {exe_name}: {exc}"
        return run
    run.exit_code = proc.returncode
    try:
        run.raw = json.loads(proc.stdout)
    except (json.JSONDecodeError, ValueError):
        run.status = "invalid_output" if proc.returncode in accept_codes else "failed"
        run.error = (f"{exe_name} exit code {proc.returncode}; output was not valid JSON. "
                     f"stderr: {proc.stderr.strip()[:300]}")
        return run
    if proc.returncode not in accept_codes:
        run.status = "failed"
        run.error = f"{exe_name} exit code {proc.returncode}: {proc.stderr.strip()[:300]}"
        return run
    run.status = "ok"
    return run


def run_bandit(repo: str, files: list) -> ScannerRun:
    run = ScannerRun(name="bandit", files_scanned=list(files))
    if not files:
        run.status, run.error = "skipped", "no changed Python files to scan"
        return run
    _execute(run, "bandit", lambda exe: [exe, "-f", "json", "-q", *files], TIMEOUTS["bandit"], repo, (0, 1))
    if run.status == "ok":
        run.raw_result_count = len(run.raw.get("results", []))
        for err in run.raw.get("errors", []):
            run.notes.append(f"bandit could not parse {err.get('filename')}: {err.get('reason')}")
    return run


def run_semgrep(repo: str, files: list, rules=SEMGREP_RULES, extra_config: str = "") -> ScannerRun:
    run = ScannerRun(name="semgrep", files_scanned=list(files))
    if not files:
        run.status, run.error = "skipped", "no changed Python files to scan"
        return run

    def build(exe):
        cmd = [exe, "--config", str(rules), "--metrics=off", "--disable-version-check", "--json", "--quiet"]
        if extra_config:
            cmd += ["--config", extra_config]
        return cmd + list(files)

    _execute(run, "semgrep", build, TIMEOUTS["semgrep"], repo, (0, 1))
    if run.status == "ok":
        run.raw_result_count = len(run.raw.get("results", []))
        for err in run.raw.get("errors", []):
            run.notes.append(f"semgrep reported: {str(err.get('message', err))[:200]}")
    return run


def run_pip_audit(repo: str, requirement_files: list) -> ScannerRun:
    run = ScannerRun(name="pip-audit", files_scanned=list(requirement_files))
    if not requirement_files:
        run.status, run.error = "skipped", "no dependency (requirements*.txt) file changed in this PR"
        return run
    merged = {"dependencies": []}
    for req in requirement_files:
        sub = ScannerRun(name="pip-audit")
        _execute(sub, "pip-audit",
                 lambda exe, r=req: [exe, "-r", r, "-f", "json", "--no-deps", "--disable-pip", "--progress-spinner", "off"],
                 TIMEOUTS["pip-audit"], repo, (0, 1))
        run.version = sub.version or run.version
        run.command = sub.command
        run.exit_code = sub.exit_code
        if sub.status != "ok":
            run.status, run.error = sub.status, f"{req}: {sub.error}"
            return run
        for dep in sub.raw.get("dependencies", []):
            dep["_requirements_file"] = req
            merged["dependencies"].append(dep)
    run.status, run.raw = "ok", merged
    run.raw_result_count = sum(len(d.get("vulns", [])) for d in merged["dependencies"])
    return run


def select_files(repo: str, changed: list):
    py, reqs = [], []
    for cf in changed:
        if cf.status == "deleted" or not (Path(repo) / cf.path).exists():
            continue
        if cf.scanned:
            py.append(cf.path)
        if Path(cf.path).name in DEPENDENCY_FILES:
            reqs.append(cf.path)
    return py, reqs


def run_all(repo: str, changed: list, only=None, force_deps: bool = False, semgrep_extra: str = "") -> list:
    py, reqs = select_files(repo, changed)
    if force_deps and not reqs and (Path(repo) / "requirements.txt").exists():
        reqs = ["requirements.txt"]
    wanted = set(only) if only else {"bandit", "semgrep", "pip-audit"}
    runs = []
    if "bandit" in wanted:
        runs.append(run_bandit(repo, py))
    if "semgrep" in wanted:
        runs.append(run_semgrep(repo, py, extra_config=semgrep_extra))
    if "pip-audit" in wanted:
        runs.append(run_pip_audit(repo, reqs))
    return runs
