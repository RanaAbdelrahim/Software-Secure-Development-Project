import json
import os
import urllib.request
from typing import Optional


class GitHubUnavailable(Exception):
    pass


def _request(url: str, accept: str, token: Optional[str], timeout: int = 20) -> str:
    req = urllib.request.Request(url, headers={"Accept": accept, "User-Agent": "cyberrange-security-agent"})
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.read().decode("utf-8", "replace")
    except Exception as exc:
        raise GitHubUnavailable(f"GitHub API request failed: {exc}") from exc


def fetch_pr_metadata(repo: str, pr_number: int, token: Optional[str] = None) -> dict:
    token = token or os.environ.get("GITHUB_TOKEN")
    data = json.loads(_request(f"https://api.github.com/repos/{repo}/pulls/{pr_number}",
                               "application/vnd.github+json", token))
    return {"number": data.get("number"), "title": data.get("title"),
            "author": (data.get("user") or {}).get("login"), "url": data.get("html_url"),
            "base_sha": (data.get("base") or {}).get("sha"), "head_sha": (data.get("head") or {}).get("sha"),
            "base_ref": (data.get("base") or {}).get("ref"), "head_ref": (data.get("head") or {}).get("ref")}


def fetch_pr_diff(repo: str, pr_number: int, token: Optional[str] = None) -> str:
    token = token or os.environ.get("GITHUB_TOKEN")
    return _request(f"https://api.github.com/repos/{repo}/pulls/{pr_number}",
                    "application/vnd.github.v3.diff", token)
