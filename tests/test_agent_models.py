import json
from pathlib import Path

from security_agent.models import Finding, ScannerStatus

SAMPLE = Path(__file__).parent / "fixtures" / "sample_intermediate.json"
FINDING_FIELDS = ["id", "tool", "rule_id", "title", "file", "line_start", "line_end", "severity",
                  "confidence", "cwe", "message", "snippet", "sources", "verdict", "evidence",
                  "stride", "status"]


def test_finding_has_the_17_contract_fields_in_order():
    f = Finding(id="SA-001", tool="bandit", rule_id="B101", title="t", file="a.py", line_start=1, line_end=1)
    assert list(f.to_dict()) == FINDING_FIELDS


def test_sample_json_matches_the_contract():
    data = json.loads(SAMPLE.read_text(encoding="utf-8"))
    assert {"findings", "scanner_statuses", "not_scanned"} <= set(data)
    for item in data["findings"]:
        assert list(item) == FINDING_FIELDS
        assert Finding.from_dict(item).to_dict() == item
    for s in data["scanner_statuses"]:
        assert ScannerStatus.from_dict(s).to_dict() == s
        assert s["status"] in ("ok", "failed", "unavailable")
