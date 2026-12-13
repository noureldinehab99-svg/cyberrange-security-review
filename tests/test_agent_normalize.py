from security_agent.normalize import normalize_bandit, normalize_pip_audit

BANDIT_RESULTS = [
    {
        "code": "5 def run(cmd):\n6     return subprocess.call(cmd, shell=True)\n",
        "filename": "app.py", "issue_confidence": "HIGH",
        "issue_cwe": {"id": 78, "link": "https://cwe.mitre.org/data/definitions/78.html"},
        "issue_severity": "HIGH", "issue_text": "subprocess call with shell=True identified.",
        "line_number": 6, "line_range": [6], "test_id": "B602",
        "test_name": "subprocess_popen_with_shell_equals_true",
    },
    {   # on an UNCHANGED line -> must be dropped
        "code": "90 h = md5(x)\n", "filename": "app.py", "issue_confidence": "HIGH",
        "issue_cwe": {"id": 327}, "issue_severity": "MEDIUM", "issue_text": "weak hash",
        "line_number": 90, "line_range": [90], "test_id": "B324", "test_name": "hashlib",
    },
    {   # file not in the diff -> must be dropped
        "code": "1 x\n", "filename": "other.py", "issue_confidence": "LOW",
        "issue_cwe": {"id": 0}, "issue_severity": "LOW", "issue_text": "x",
        "line_number": 1, "line_range": [1], "test_id": "B101", "test_name": "assert_used",
    },
]
CHANGED = {"app.py": [(5, 8)], "requirements.txt": [(2, 2)]}


def test_bandit_keeps_only_changed_lines_and_maps_fields():
    findings = normalize_bandit(BANDIT_RESULTS, CHANGED)
    assert len(findings) == 1
    f = findings[0]
    assert (f.tool, f.rule_id, f.file, f.line_start, f.line_end) == ("bandit", "B602", "app.py", 6, 6)
    assert (f.severity, f.confidence, f.cwe) == ("high", "high", "CWE-78")
    assert f.snippet.endswith("subprocess.call(cmd, shell=True)")
    assert f.sources == ["bandit"]
    assert (f.verdict, f.status, f.evidence, f.stride) == ("unvalidated", "pending", "", "")


def test_bandit_windows_and_absolute_paths_are_normalised(tmp_path):
    item = dict(BANDIT_RESULTS[0], filename=str(tmp_path / "app.py"))
    assert normalize_bandit([item], CHANGED, repo_dir=str(tmp_path))[0].file == "app.py"
    item = dict(BANDIT_RESULTS[0], filename=".\\app.py")
    assert normalize_bandit([item], CHANGED)[0].file == "app.py"


REQ_LINES = ["Flask==2.0.1", "# comment", "Werkzeug==3.1.3", "pytest==8.3.4"]
DEPS = [
    {"name": "flask", "version": "2.0.1", "vulns": [
        {"id": "PYSEC-2023-62", "fix_versions": ["2.2.5"], "aliases": ["CVE-2023-30861"],
         "description": "Cookie   leak\nin proxies."}]},
    {"name": "Werkzeug", "version": "3.1.3", "vulns": [{"id": "PYSEC-X", "fix_versions": []}]},
    {"name": "click", "version": "8.0", "vulns": [{"id": "PYSEC-T"}]},  # transitive
    {"name": "pytest", "version": "8.3.4", "vulns": []},
]


def test_pip_audit_links_to_changed_requirements_line_only():
    findings = normalize_pip_audit(DEPS, {"requirements.txt": [(1, 1)]}, REQ_LINES)
    assert len(findings) == 1  # Werkzeug is line 3 (unchanged), click is transitive
    f = findings[0]
    assert (f.file, f.line_start, f.line_end) == ("requirements.txt", 1, 1)
    assert f.rule_id == "PYSEC-2023-62" and f.cwe == "CWE-1395"
    assert f.snippet == "Flask==2.0.1" and f.sources == ["pip-audit"]
    assert "CVE-2023-30861" in f.message and "2.2.5" in f.message
    assert "\n" not in f.message


def test_pip_audit_nothing_changed_means_no_findings():
    assert normalize_pip_audit(DEPS, {}, REQ_LINES) == []
