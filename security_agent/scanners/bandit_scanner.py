"""Run Bandit on the changed Python files."""
from __future__ import annotations

import json
import subprocess
from typing import Any, Dict, List, Sequence, Tuple

from ..models import SCANNER_FAILED, SCANNER_OK, SCANNER_UNAVAILABLE, ScannerStatus
from . import tail, tool_command

NAME = "bandit"


def run_bandit(
    files: Sequence[str],
    cwd: str = ".",
    timeout: int = 120,
    runner=subprocess.run,
) -> Tuple[ScannerStatus, List[Dict[str, Any]]]:
    """Return (status, raw Bandit results). Never raises."""
    if not files:
        return ScannerStatus(NAME, SCANNER_OK, "no changed Python files"), []
    cmd = tool_command("bandit", "bandit")
    if cmd is None:
        return ScannerStatus(NAME, SCANNER_UNAVAILABLE, "bandit is not installed (pip install bandit)"), []
    try:
        proc = runner(
            cmd + ["-f", "json", "-q", *files], cwd=cwd, capture_output=True,
            text=True, encoding="utf-8", errors="replace", timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return ScannerStatus(NAME, SCANNER_FAILED, f"bandit timed out after {timeout}s"), []
    except (OSError, ValueError) as exc:
        return ScannerStatus(NAME, SCANNER_FAILED, f"bandit could not start: {exc}"), []

    try:
        data = json.loads(proc.stdout)
        if not isinstance(data, dict):
            raise ValueError("unexpected JSON shape")
    except ValueError:
        detail = tail(proc.stderr) or f"exit code {proc.returncode}"
        return ScannerStatus(NAME, SCANNER_FAILED, f"bandit produced no valid JSON: {detail}"), []

    if proc.returncode not in (0, 1):  # 0 = clean, 1 = issues found
        return ScannerStatus(NAME, SCANNER_FAILED, f"bandit exited with code {proc.returncode}"), []

    results = data.get("results", [])
    errors = data.get("errors", [])
    if errors:  # partial scan: some files could not be parsed
        names = ", ".join(str(e.get("filename", "?")) for e in errors[:5])
        return ScannerStatus(NAME, SCANNER_FAILED, f"bandit could not scan: {names}"), results
    return ScannerStatus(NAME, SCANNER_OK, f"scanned {len(files)} file(s)"), results
