"""Data contract shared by all parts of the security review agent.

See CONTRACT.md for the meaning of every field.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field, fields
from typing import Any, Dict, List, Optional

SCHEMA_VERSION = "1.0"

# Allowed values ---------------------------------------------------------
LEVELS = ("unknown", "low", "medium", "high")  # severity and confidence
SCANNER_OK = "ok"
SCANNER_FAILED = "failed"
SCANNER_UNAVAILABLE = "unavailable"
SCANNER_STATES = (SCANNER_OK, SCANNER_FAILED, SCANNER_UNAVAILABLE)

VERDICT_UNVALIDATED = "unvalidated"  # Member 3 default; Member 4 sets the real verdict
STATUS_PENDING = "pending"  # human review status


@dataclass
class Finding:
    id: str
    tool: str
    rule_id: str
    title: str
    file: str
    line_start: int
    line_end: int
    severity: str = "unknown"
    confidence: str = "unknown"
    cwe: Optional[str] = None
    message: str = ""
    snippet: str = ""
    sources: List[str] = field(default_factory=list)
    verdict: str = VERDICT_UNVALIDATED
    evidence: str = ""
    stride: str = ""
    status: str = STATUS_PENDING

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Finding":
        names = {f.name for f in fields(cls)}
        return cls(**{k: v for k, v in data.items() if k in names})


@dataclass
class ScannerStatus:
    name: str
    status: str = SCANNER_OK
    message: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ScannerStatus":
        return cls(**{k: data[k] for k in ("name", "status", "message") if k in data})
