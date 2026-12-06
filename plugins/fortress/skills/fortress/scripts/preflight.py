#!/usr/bin/env python3
"""FORTRESS preflight (phase 0): which helper tools are present, how to install the missing ones,
and what a run will send off the machine. It never installs anything.

  python3 preflight.py [--repo .] [--offline]

Prints JSON. Install commands are quoted from each tool's official documentation (URLs below,
checked 2026-12-06); where the official docs couldn't be read, only the docs URL is given.
"""
from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
from pathlib import Path

TOOLS = [
    {"name": "semgrep", "role": "SAST rules (SARIF via --sarif / --sarif-output=FILE)",
     "bin": "semgrep", "version_args": ["--version"],
     "install": ["python3 -m pip install semgrep", "pipx install semgrep", "brew install semgrep"],
     "docs": "https://github.com/semgrep/semgrep"},
    {"name": "osv-scanner", "role": "dependency vulnerabilities (SARIF via --format sarif)",
     "bin": "osv-scanner", "version_args": None,
     "install": ["go install github.com/google/osv-scanner/v2/cmd/osv-scanner@latest", "brew install osv-scanner"],
     "docs": "https://github.com/google/osv-scanner/blob/main/docs/installation.md"},
    {"name": "gitleaks", "role": "committed secrets (SARIF via --report-format sarif)",
     "bin": "gitleaks", "version_args": ["version"],
     "install": ["brew install gitleaks", "docker pull zricethezav/gitleaks:latest"],
     "docs": "https://github.com/gitleaks/gitleaks"},
    {"name": "trufflehog", "role": "committed secrets (SARIF via --sarif)",
     "bin": "trufflehog", "version_args": ["--version"],
     "install": ["brew install trufflehog"],
     "docs": "https://github.com/trufflesecurity/trufflehog"},
    {"name": "syft", "role": "SBOM (CycloneDX via -o cyclonedx-json); no SARIF",
     "bin": "syft", "version_args": None,
     "install": [],
     "docs": "https://github.com/anchore/syft"},
    {"name": "cdxgen", "role": "SBOM (CycloneDX); no SARIF",
     "bin": "cdxgen", "version_args": ["--version"],
     "install": ["npm install -g @cdxgen/cdxgen --ignore-scripts --min-release-age=2", "brew install cdxgen"],
     "docs": "https://github.com/CycloneDX/cdxgen"},
]
LOCKFILES = ("package-lock.json", "requirements.txt", "Pipfile.lock", "poetry.lock", "go.mod")
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "vendor", ".fortress"}


def _version(bin_path: str, args):
    if not args:
        return None
    try:
        r = subprocess.run([bin_path, *args], capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.TimeoutExpired):
        return None
    out = (r.stdout or r.stderr).strip().splitlines()
    return out[0][:120] if out else None


def _python_cvss():
    try:
        from importlib.metadata import PackageNotFoundError, version
        return version("cvss")
    except Exception:  # noqa: BLE001 - PackageNotFoundError or a broken install: report as missing
        return None


def lockfiles(repo: Path) -> list:
    found = []
    for p in sorted(repo.rglob("*")):
        rel = p.relative_to(repo)
        if p.is_file() and p.name in LOCKFILES and not (set(rel.parts) & SKIP_DIRS):
            found.append(rel.as_posix())
    return found


def preflight(repo: Path, offline: bool = False, which=shutil.which) -> dict:
    tools = []
    for t in TOOLS:
        path = which(t["bin"])
        tools.append({"name": t["name"], "role": t["role"], "present": bool(path), "path": path,
                      "version": _version(path, t["version_args"]) if path else None,
                      "install": [] if path else t["install"], "docs": t["docs"]})
    cv = _python_cvss()
    tools.append({"name": "python cvss", "role": "CVSS 4.0 scoring (required by scripts/cvss4.py)",
                  "present": cv is not None, "path": None, "version": cv,
                  "install": [] if cv else ["python3 -m pip install 'cvss>=3.6,<4'"],
                  "docs": "https://github.com/RedHatProductSecurity/cvss"})
    locks = lockfiles(Path(repo))
    network = []
    if locks and not offline:
        network.append({"host": "api.osv.dev", "what": "package names and versions from " + ", ".join(locks),
                        "why": "known-vulnerability lookup (scripts/osv_lookup.py)"})
    return {
        "tools": tools,
        "claude_security_plugin": {"check": "claude plugin list", "install": "/plugin install claude-security@claude-plugins-official",
                                   "docs": "https://github.com/anthropics/claude-plugins-official/tree/main/plugins/claude-security"},
        "lockfiles": locks,
        "network": network,
        "offline": offline,
        "notes": ["FORTRESS never installs tools. Missing tools are skipped and the report says what didn't run.",
                  "Builds, tests and package scripts in the repository are not run without explicit consent."],
    }


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--repo", default=".")
    ap.add_argument("--offline", action="store_true")
    a = ap.parse_args(argv)
    print(json.dumps(preflight(Path(a.repo), a.offline), indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
