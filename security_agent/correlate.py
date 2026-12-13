"""Merge duplicate or related findings and assign stable IDs."""
from __future__ import annotations

from typing import Dict, List

from .models import Finding

RANK = {"unknown": 0, "low": 1, "medium": 2, "high": 3}

# Rule IDs that describe the same kind of weakness, used when CWE is missing.
RULE_FAMILIES = {
    "B602": "command-injection", "B603": "command-injection", "B604": "command-injection",
    "B605": "command-injection", "B606": "command-injection", "B607": "command-injection",
    "B608": "sql-injection",
    "B301": "deserialization", "B302": "deserialization", "B403": "deserialization",
    "B105": "hardcoded-secret", "B106": "hardcoded-secret", "B107": "hardcoded-secret",
    "B303": "weak-crypto", "B324": "weak-crypto",
}


def _family(f: Finding) -> str:
    return RULE_FAMILIES.get(f.rule_id, "")


def related(a: Finding, b: Finding) -> bool:
    """Same file + overlapping lines + (same CWE or same rule family or same rule)."""
    if a.file != b.file or a.line_start > b.line_end or b.line_start > a.line_end:
        return False
    if a.cwe and a.cwe == b.cwe:
        return True
    if _family(a) and _family(a) == _family(b):
        return True
    return a.rule_id == b.rule_id and a.rule_id != ""


def _merge(group: List[Finding]) -> Finding:
    primary = max(group, key=lambda f: (RANK[f.severity], RANK[f.confidence]))
    merged = Finding.from_dict(primary.to_dict())
    merged.line_start = min(f.line_start for f in group)
    merged.line_end = max(f.line_end for f in group)
    merged.severity = max((f.severity for f in group), key=RANK.get)
    merged.confidence = max((f.confidence for f in group), key=RANK.get)
    merged.cwe = next((f.cwe for f in [primary] + group if f.cwe), None)
    merged.sources = sorted({s for f in group for s in f.sources})
    others = [f for f in group if f is not primary]
    if others:
        merged.message += " Also reported by: " + "; ".join(
            f"{f.tool} {f.rule_id}" for f in others) + "."
    return merged


def correlate(findings: List[Finding]) -> List[Finding]:
    """Cluster related findings (transitively), merge each cluster, assign SA-001, SA-002, ..."""
    parent = list(range(len(findings)))

    def find(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    for i in range(len(findings)):
        for j in range(i + 1, len(findings)):
            if related(findings[i], findings[j]):
                parent[find(j)] = find(i)

    clusters: Dict[int, List[Finding]] = {}
    for i, f in enumerate(findings):
        clusters.setdefault(find(i), []).append(f)

    merged = [_merge(g) for g in clusters.values()]
    merged.sort(key=lambda f: (f.file, f.line_start, f.rule_id))
    for n, f in enumerate(merged, start=1):
        f.id = f"SA-{n:03d}"
    return merged
