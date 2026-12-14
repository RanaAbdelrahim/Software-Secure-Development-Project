from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

PACKAGE_DIR = Path(__file__).resolve().parent
SEMGREP_RULES = PACKAGE_DIR / "semgrep_rules.yml"
FALSE_POSITIVE_FILE = PACKAGE_DIR / "false_positives.json"
DEFAULT_OUTPUT_DIR = "security_reports"

TIMEOUTS = {"bandit": 120, "semgrep": 300, "pip-audit": 180}

SEVERITIES = ["Informational", "Low", "Medium", "High", "Critical"]
CONFIDENCES = ["Low", "Medium", "High"]

AUTOMATED_REVIEWER_NAMES = {"agent", "bot", "security-agent", "security_agent", "github-actions",
                            "github-actions[bot]", "claude", "ai", "automation", "ci"}

SUPPORTED_SOURCE_SUFFIXES = {".py"}
DEPENDENCY_FILES = {"requirements.txt", "requirements-dev.txt", "requirements-security.txt"}


@dataclass
class ChangedFile:
    path: str
    status: str
    old_path: Optional[str] = None
    added_ranges: list = field(default_factory=list)
    is_binary: bool = False
    scanned: bool = False
    skip_reason: str = ""


@dataclass
class ScannerRun:
    name: str
    status: str = "not_run"
    version: str = ""
    command: str = ""
    exit_code: Optional[int] = None
    error: str = ""
    files_scanned: list = field(default_factory=list)
    raw_result_count: int = 0
    notes: list = field(default_factory=list)
    raw: object = None


@dataclass
class Finding:
    id: str = ""
    title: str = ""
    scanners: list = field(default_factory=list)
    rule_ids: list = field(default_factory=list)
    file: str = ""
    start_line: int = 0
    end_line: int = 0
    severity: str = "Low"
    confidence: str = "Low"
    category: str = "other"
    cwe: list = field(default_factory=list)
    evidence: str = ""
    explanation: str = ""
    stride: list = field(default_factory=list)
    impact: str = ""
    remediation: str = ""
    review_status: str = "pending_human_review"
    attribution: str = "not_line_attributable"
    validation: dict = field(default_factory=dict)
    severity_rationale: str = ""
    confidence_rationale: str = ""
    sources: list = field(default_factory=list)
    fingerprint: str = ""
    false_positive_record: Optional[dict] = None
