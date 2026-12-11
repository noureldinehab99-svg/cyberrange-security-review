"""Run pip-audit on requirements.txt (only called when requirements.txt changed)."""
from __future__ import annotations

import json
import subprocess
from typing import Any, Dict, List, Tuple

from ..models import SCANNER_FAILED, SCANNER_OK, SCANNER_UNAVAILABLE, ScannerStatus
from . import tail, tool_command

NAME = "pip-audit"


def run_pip_audit(
    requirements: str = "requirements.txt",
    cwd: str = ".",
    timeout: int = 180,
    runner=subprocess.run,
) -> Tuple[ScannerStatus, List[Dict[str, Any]]]:
    """Return (status, raw 'dependencies' list). Never raises."""
    cmd = tool_command("pip-audit", "pip_audit")
    if cmd is None:
        return ScannerStatus(NAME, SCANNER_UNAVAILABLE, "pip-audit is not installed (pip install pip-audit)"), []
    try:
        proc = runner(
            cmd + ["-r", requirements, "-f", "json"], cwd=cwd, capture_output=True,
            text=True, encoding="utf-8", errors="replace", timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return ScannerStatus(NAME, SCANNER_FAILED, f"pip-audit timed out after {timeout}s"), []
    except (OSError, ValueError) as exc:
        return ScannerStatus(NAME, SCANNER_FAILED, f"pip-audit could not start: {exc}"), []

    try:
        data = json.loads(proc.stdout)
    except ValueError:
        detail = tail(proc.stderr) or f"exit code {proc.returncode}"
        return ScannerStatus(NAME, SCANNER_FAILED, f"pip-audit produced no valid JSON (network?): {detail}"), []

    # Newer versions: {"dependencies": [...]}; older versions: a bare list.
    deps = data.get("dependencies", []) if isinstance(data, dict) else data
    if not isinstance(deps, list):
        return ScannerStatus(NAME, SCANNER_FAILED, "pip-audit returned an unexpected JSON shape"), []
    return ScannerStatus(NAME, SCANNER_OK, f"audited {len(deps)} dependencies"), deps
