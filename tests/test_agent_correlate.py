from security_agent.correlate import correlate
from security_agent.models import Finding


def mk(tool, rule, file="app.py", a=10, b=10, cwe=None, sev="low", conf="low"):
    return Finding(id="", tool=tool, rule_id=rule, title=rule, file=file, line_start=a,
                   line_end=b, severity=sev, confidence=conf, cwe=cwe,
                   message=f"{tool} says {rule}", sources=[tool])


def test_same_file_overlapping_lines_same_cwe_are_merged():
    out = correlate([
        mk("bandit", "B608", a=10, b=10, cwe="CWE-89", sev="medium", conf="medium"),
        mk("semgrep", "sqli-rule", a=10, b=12, cwe="CWE-89", sev="high", conf="high"),
    ])
    assert len(out) == 1
    f = out[0]
    assert f.sources == ["bandit", "semgrep"]
    assert (f.line_start, f.line_end) == (10, 12)
    assert (f.severity, f.confidence) == ("high", "high")
    assert f.tool == "semgrep" and "bandit B608" in f.message


def test_rule_family_merges_when_cwe_missing():
    out = correlate([mk("bandit", "B602"), mk("bandit", "B605")])
    assert len(out) == 1


def test_unrelated_findings_in_same_file_are_not_merged():
    out = correlate([mk("bandit", "B608", a=10, cwe="CWE-89"),
                     mk("bandit", "B324", a=11, cwe="CWE-327")])
    assert len(out) == 2


def test_same_cwe_but_non_overlapping_lines_are_not_merged():
    out = correlate([mk("bandit", "B608", a=10, cwe="CWE-89"),
                     mk("bandit", "B608", a=40, cwe="CWE-89")])
    assert len(out) == 2


def test_different_files_are_not_merged():
    out = correlate([mk("bandit", "B608", file="a.py", cwe="CWE-89"),
                     mk("bandit", "B608", file="b.py", cwe="CWE-89")])
    assert len(out) == 2


def test_ids_are_stable_and_sorted_by_file_then_line():
    out = correlate([mk("bandit", "B1", file="z.py", a=1), mk("bandit", "B2", file="a.py", a=9),
                     mk("bandit", "B3", file="a.py", a=2)])
    assert [(f.id, f.file, f.line_start) for f in out] == [
        ("SA-001", "a.py", 2), ("SA-002", "a.py", 9), ("SA-003", "z.py", 1)]


def test_empty_input():
    assert correlate([]) == []
