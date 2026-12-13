"""Scanner wrappers. A missing or crashing tool becomes a ScannerStatus, never an exception."""
from __future__ import annotations

import importlib.util
import shutil
import sys
from typing import List, Optional


def tool_command(executable: str, module: str) -> Optional[List[str]]:
    """Return the command prefix to run a tool, or None if it is not installed."""
    path = shutil.which(executable)
    if path:
        return [path]
    if importlib.util.find_spec(module):
        return [sys.executable, "-m", module]
    return None


def tail(text: str, limit: int = 300) -> str:
    text = (text or "").strip().replace("\n", " ")
    return text[-limit:]
