"""Convert raw scanner output into Finding objects, keeping only changed lines."""
from __future__ import annotations

import os
import posixpath
import re
from typing import Any, Dict, List, Sequence

from .diff import LineRange, overlaps
from .models import Finding

CWE_FOR_VULNERABLE_DEPENDENCY = "CWE-1395"  # Dependency on Vulnerable Third-Party Component


def _posix(path: str, repo_dir: str = ".") -> str:
    if os.path.isabs(path):
        try:
            path = os.path.relpath(path, repo_dir)
        except ValueError:  # different drive on Windows
            pass
    return posixpath.normpath(path.replace("\\", "/"))


def _level(value: Any) -> str:
    value = str(value or "").lower()
    return value if value in ("low", "medium", "high") else "unknown"


def _clean_snippet(code: str) -> str:
    """Bandit prefixes each line with its line number ('12 foo()'); remove it."""
    lines = [re.sub(r"^\d+\s?", "", ln) for ln in (code or "").splitlines()]
    return "\n".join(lines).strip()


def normalize_bandit(
    results: Sequence[Dict[str, Any]],
    changed: Dict[str, List[LineRange]],
    repo_dir: str = ".",
) -> List[Finding]:
    findings: List[Finding] = []
    for item in results:
        file = _posix(item.get("filename", ""), repo_dir)
        if file not in changed:
            continue
        line_range = item.get("line_range") or [item.get("line_number", 0)]
        start, end = min(line_range), max(line_range)
        if not overlaps(changed[file], start, end):
            continue
        cwe_id = (item.get("issue_cwe") or {}).get("id")
        test_name = str(item.get("test_name", "")).replace("_", " ")
        findings.append(Finding(
            id="", tool="bandit", rule_id=str(item.get("test_id", "")),
            title=test_name or str(item.get("test_id", "")),
            file=file, line_start=start, line_end=end,
            severity=_level(item.get("issue_severity")),
            confidence=_level(item.get("issue_confidence")),
            cwe=f"CWE-{cwe_id}" if cwe_id else None,
            message=str(item.get("issue_text", "")),
            snippet=_clean_snippet(item.get("code", "")),
            sources=["bandit"],
        ))
    return findings


def _package_name(requirement_line: str) -> str:
    match = re.match(r"\s*([A-Za-z0-9][A-Za-z0-9._-]*)", requirement_line)
    return re.sub(r"[-_.]+", "-", match.group(1)).lower() if match else ""


def normalize_pip_audit(
    dependencies: Sequence[Dict[str, Any]],
    changed: Dict[str, List[LineRange]],
    requirements_lines: Sequence[str],
    requirements_file: str = "requirements.txt",
) -> List[Finding]:
    """One finding per (package, vulnerability), linked to its changed requirements.txt line."""
    ranges = changed.get(requirements_file, [])
    line_of = {}
    for number, text in enumerate(requirements_lines, start=1):
        if text.strip() and not text.lstrip().startswith("#"):
            line_of.setdefault(_package_name(text), (number, text.strip()))

    findings: List[Finding] = []
    for dep in dependencies:
        name = str(dep.get("name", ""))
        located = line_of.get(re.sub(r"[-_.]+", "-", name).lower())
        if not located or not overlaps(ranges, located[0], located[0]):
            continue  # not a changed line (or a transitive dependency): out of scope
        number, text = located
        for vuln in dep.get("vulns", []):
            vuln_id = str(vuln.get("id", ""))
            aliases = ", ".join(vuln.get("aliases", []))
            fixes = ", ".join(vuln.get("fix_versions", [])) or "none published"
            description = " ".join(str(vuln.get("description", "")).split())[:300]
            findings.append(Finding(
                id="", tool="pip-audit", rule_id=vuln_id,
                title=f"Vulnerable dependency: {name} {dep.get('version', '')}".strip(),
                file=requirements_file, line_start=number, line_end=number,
                severity="unknown", confidence="high", cwe=CWE_FOR_VULNERABLE_DEPENDENCY,
                message=(f"{name} {dep.get('version', '')} has known vulnerability {vuln_id}"
                         f"{' (' + aliases + ')' if aliases else ''}. Fix versions: {fixes}. {description}").strip(),
                snippet=text, sources=["pip-audit"],
            ))
    return findings
