"""Human-approved false-positive memory; matching is read-only."""
from __future__ import annotations

import hashlib
import json
import re
from datetime import date as date_type
from pathlib import Path

STORE = Path(__file__).with_name("false_positives.json")


def _normal_snippet(value):
    value = str(value or "").strip()
    value = re.sub(r"^\s*\d+\s*:\s*", "", value)
    return re.sub(r"\s+", " ", value).strip()


def _file(value):
    return str(value or "").replace("\\", "/").removeprefix("./")


def fingerprint(finding):
    rule = str(finding.get("rule_id", ""))
    file_name = _file(finding.get("file", ""))
    snippet = _normal_snippet(finding.get("snippet", ""))
    digest = hashlib.sha256(snippet.encode("utf-8")).hexdigest()
    return f"{rule}|{file_name}|{digest}"


def load_false_positives(path=STORE):
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError):
        return []
    return data if isinstance(data, list) else []


def _valid_iso_date(value):
    try:
        date_type.fromisoformat(str(value))
        return True
    except (TypeError, ValueError):
        return False


def _approved(record):
    return bool(
        str(record.get("approved_by", "")).strip()
        and str(record.get("reason", "")).strip()
        and _valid_iso_date(record.get("date"))
        and record.get("scope") in {"file", "rule"}
        and bool(str(record.get("fingerprint", "")).strip())
    )


def match_approved_fp(finding, records):
    current = fingerprint(finding)
    for record in records or []:
        if not isinstance(record, dict) or not _approved(record):
            continue
        if record["scope"] == "file":
            if (
                record.get("fingerprint") == current
                and _file(record.get("file")) == _file(finding.get("file"))
                and record.get("rule_id") == finding.get("rule_id")
            ):
                return record
        elif record["scope"] == "rule" and record.get("rule_id") == finding.get("rule_id"):
            return record
    return None


def approve_false_positive(finding, reason, approved_by, scope="file", path=STORE, date=None):
    if scope not in {"file", "rule"}:
        raise ValueError("scope must be 'file' or 'rule'")
    if not str(reason).strip() or not str(approved_by).strip():
        raise ValueError("reason and approved_by are required")
    approval_date = str(date or date_type.today().isoformat())
    if not _valid_iso_date(approval_date):
        raise ValueError("date must be a valid ISO date (YYYY-MM-DD)")

    record = {
        "scope": scope,
        "rule_id": str(finding.get("rule_id", "")),
        "reason": str(reason).strip(),
        "approved_by": str(approved_by).strip(),
        "date": approval_date,
    }
    if not finding.get("file"):
        raise ValueError("finding file is required to create a fingerprint")
    record.update({"file": _file(finding.get("file")), "fingerprint": fingerprint(finding)})
    if not record["rule_id"]:
        raise ValueError("finding rule_id is required")

    data = load_false_positives(path)
    if record not in data:
        data.append(record)
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return record
