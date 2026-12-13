"""Find which files and lines a PR changed (git diff --unified=0 BASE...HEAD)."""
from __future__ import annotations

import re
import subprocess
from typing import Dict, List, Tuple

LineRange = Tuple[int, int]  # inclusive (start, end), 1-based, in the NEW file

HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


class DiffError(RuntimeError):
    """git could not produce the diff (bad SHA, not a repo, git missing...)."""


def is_relevant(path: str) -> bool:
    """Only Python files and the root requirements.txt are reviewed."""
    path = path.replace("\\", "/")
    return path.endswith(".py") or path == "requirements.txt"


def _clean_path(raw: str) -> str:
    raw = raw.split("\t")[0].strip()
    if len(raw) >= 2 and raw[0] == raw[-1] == '"':
        raw = raw[1:-1]
    return raw[2:] if raw.startswith("b/") else raw


def _merge(ranges: List[LineRange]) -> List[LineRange]:
    merged: List[LineRange] = []
    for start, end in sorted(ranges):
        if merged and start <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return merged


def parse_diff(text: str) -> Dict[str, List[LineRange]]:
    """Parse `git diff --unified=0` output into {file: [(start, end), ...]}.

    - new files: every line is "changed"
    - deleted files (+++ /dev/null): skipped
    - renamed files: reported under the NEW name (from the +++ line)
    - pure deletions (+N,0) and pure renames: no changed lines, so nothing reported
    """
    changes: Dict[str, List[LineRange]] = {}
    current = None
    in_header = False
    for line in text.splitlines():
        if line.startswith("diff --git "):
            current, in_header = None, True
            continue
        if in_header:
            if line.startswith("+++ "):
                target = line[4:].split("\t")[0].strip()
                if target == "/dev/null":
                    current = None
                else:
                    path = _clean_path(target)
                    current = path if is_relevant(path) else None
                continue
            if line.startswith("@@"):
                in_header = False  # fall through to hunk parsing
            else:
                continue
        match = HUNK_RE.match(line)
        if match and current:
            start = int(match.group(1))
            count = int(match.group(2)) if match.group(2) is not None else 1
            if count > 0:
                changes.setdefault(current, []).append((start, start + count - 1))
    return {f: _merge(r) for f, r in sorted(changes.items())}


def get_changed_lines(base: str, head: str, repo_dir: str = ".") -> Dict[str, List[LineRange]]:
    for ref in (base, head):
        if not ref or ref.startswith("-"):
            raise DiffError(f"invalid git ref: {ref!r}")
    cmd = [
        "git", "-c", "core.quotepath=false", "diff", "--unified=0", "--no-color",
        "--no-ext-diff", "--find-renames", "--src-prefix=a/", "--dst-prefix=b/",
        f"{base}...{head}", "--",
    ]
    try:
        proc = subprocess.run(
            cmd, cwd=repo_dir, capture_output=True, text=True,
            encoding="utf-8", errors="replace", timeout=60,
        )
    except FileNotFoundError as exc:
        raise DiffError("git is not installed or not on PATH") from exc
    except subprocess.TimeoutExpired as exc:
        raise DiffError("git diff timed out") from exc
    if proc.returncode != 0:
        raise DiffError(proc.stderr.strip() or f"git diff failed ({proc.returncode})")
    return parse_diff(proc.stdout)


def overlaps(ranges: List[LineRange], start: int, end: int) -> bool:
    """True if [start, end] touches any changed range."""
    return any(start <= r_end and end >= r_start for r_start, r_end in ranges)
