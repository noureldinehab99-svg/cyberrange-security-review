"""Command line entry point.

    python -m security_agent --base BASE_SHA --head HEAD_SHA --out security_reports/

Reads the repository, writes ONLY <out>/intermediate.json. It never edits, commits or merges code.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone
from typing import Any, Dict, List

from .correlate import correlate
from .diff import DiffError, get_changed_lines
from .models import SCHEMA_VERSION, Finding, ScannerStatus
from .normalize import normalize_bandit, normalize_pip_audit
from .scanners.bandit_scanner import run_bandit
from .scanners.pip_audit_scanner import run_pip_audit

REQUIREMENTS = "requirements.txt"


def _not_scanned(tool: str, target: str, reason: str) -> Dict[str, str]:
    return {"tool": tool, "target": target, "reason": reason}


def run_review(base: str, head: str, repo_dir: str = ".") -> Dict[str, Any]:
    changed = get_changed_lines(base, head, repo_dir)
    statuses: List[ScannerStatus] = []
    skipped: List[Dict[str, str]] = []
    raw_findings: List[Finding] = []

    # --- Bandit: changed .py files that exist in the working tree -------------
    py_files = sorted(f for f in changed if f.endswith(".py"))
    present = [f for f in py_files if os.path.isfile(os.path.join(repo_dir, f))]
    for f in set(py_files) - set(present):
        skipped.append(_not_scanned("bandit", f, "file not found in working tree (check out HEAD first)"))
    status, results = run_bandit(present, cwd=repo_dir)
    statuses.append(status)
    if not present:
        skipped.append(_not_scanned("bandit", "*.py", "no changed Python files"))
    elif status.status != "ok":
        skipped.extend(_not_scanned("bandit", f, status.message) for f in present)
    raw_findings += normalize_bandit(results, changed, repo_dir)

    # --- pip-audit: only when requirements.txt changed -------------------------
    req_path = os.path.join(repo_dir, REQUIREMENTS)
    if REQUIREMENTS in changed and os.path.isfile(req_path):
        status, deps = run_pip_audit(REQUIREMENTS, cwd=repo_dir)
        statuses.append(status)
        if status.status != "ok":
            skipped.append(_not_scanned("pip-audit", REQUIREMENTS, status.message))
        with open(req_path, encoding="utf-8", errors="replace") as fh:
            raw_findings += normalize_pip_audit(deps, changed, fh.read().splitlines())
    else:
        reason = "requirements.txt not changed" if REQUIREMENTS not in changed else "requirements.txt not found"
        statuses.append(ScannerStatus("pip-audit", "ok", f"not run: {reason}"))
        skipped.append(_not_scanned("pip-audit", REQUIREMENTS, reason))

    findings = correlate(raw_findings)
    return {
        "schema_version": SCHEMA_VERSION,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "base": base,
        "head": head,
        "changed_files": {f: [list(r) for r in rs] for f, rs in changed.items()},
        "findings": [f.to_dict() for f in findings],
        "scanner_statuses": [s.to_dict() for s in statuses],
        "not_scanned": skipped,
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="security_agent", description="Scan only the lines changed in a PR.")
    parser.add_argument("--base", required=True, help="base commit SHA / ref")
    parser.add_argument("--head", required=True, help="head commit SHA / ref")
    parser.add_argument("--out", default="security_reports", help="output folder (default: security_reports)")
    parser.add_argument("--repo", default=".", help="repository root (default: current folder)")
    args = parser.parse_args(argv)

    try:
        report = run_review(args.base, args.head, args.repo)
    except DiffError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    os.makedirs(args.out, exist_ok=True)
    path = os.path.join(args.out, "intermediate.json")
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2, ensure_ascii=False)
        fh.write("\n")
    print(f"{len(report['findings'])} finding(s), "
          f"{len(report['not_scanned'])} not-scanned item(s) -> {path}")
    return 0
