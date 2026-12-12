"""Unit tests for Member 4's contextual validation and report pipeline."""
import json

from security_agent.validate import validate_finding
from security_agent.stride import map_stride
from security_agent.severity import assess
from security_agent.false_positives import (
    approve_false_positive, fingerprint, load_false_positives, match_approved_fp,
)
from security_agent.finalize import finalize_intermediate
from security_agent.report import write_reports


def _source(tmp_path, name, code):
    path = tmp_path / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(code, encoding="utf-8")
    return path


def test_contextual_validation_actionable_sql_with_user_input(tmp_path):
    _source(tmp_path, "app.py", '''from flask import request
def search():
    q = request.args.get("q")
    sql = f"SELECT * FROM users WHERE name = '{q}'"
    return db.execute(sql)
''')
    result = validate_finding({"file": "app.py", "line_start": 4, "rule_id": "B608"}, tmp_path)
    assert result["verdict"] == "actionable"
    assert result["user_input"] is True
    assert "SQL text is dynamically constructed" in result["reasoning"]
    assert len(result["context"].splitlines()) <= 11


def test_parameterized_sql_is_likely_false_positive(tmp_path):
    _source(tmp_path, "db.py", '''def lookup(uid):
    return db.execute("SELECT * FROM users WHERE id = ?", (uid,))
''')
    result = validate_finding({"file": "db.py", "line_start": 2, "rule_id": "B608"}, tmp_path)
    assert result["verdict"] == "likely_false_positive"


def test_unknown_rule_requires_human_review(tmp_path):
    _source(tmp_path, "x.py", "value = object()\n")
    result = validate_finding({"file": "x.py", "line_start": 1, "rule_id": "UNKNOWN"}, tmp_path)
    assert result["verdict"] == "needs_review"


def test_stride_uses_cwe_and_includes_reason():
    result = map_stride({"cwe": "CWE-862", "rule_id": "unknown"})
    assert result["stride"] == "Elevation of Privilege"
    assert "authorization" in result["stride_reason"].lower()


def test_severity_and_confidence_use_verdict_and_evidence():
    result = assess({"verdict": "actionable", "rule_id": "B608", "evidence": "user input reaches SQL"})
    assert result["severity"] == "high"
    assert result["confidence"] == "high"
    result = assess({"verdict": "needs_review", "rule_id": "unknown"})
    assert result["severity"] == "unknown"
    assert result["confidence"] == "low"


def test_false_positive_requires_human_approval_and_fingerprint(tmp_path):
    store = tmp_path / "false_positives.json"
    finding = {"rule_id": "B608", "file": "app.py", "snippet": "query = 'SELECT 1'"}
    record = approve_false_positive(finding, "Reviewed and safe", "Reviewer A", "file", store)
    assert record["fingerprint"] == fingerprint(finding)
    assert record["scope"] == "file"
    loaded = load_false_positives(store)
    assert match_approved_fp(finding, loaded) == record
    changed = {**finding, "snippet": "query = 'SELECT 2'"}
    assert match_approved_fp(changed, loaded) is None


def test_rule_scoped_approval_still_stores_fingerprint(tmp_path):
    store = tmp_path / "false_positives.json"
    finding = {"rule_id": "B101", "file": "tests/test_x.py", "snippet": "assert True"}
    record = approve_false_positive(finding, "Test assertion", "Reviewer B", "rule", store)
    assert record["fingerprint"]
    assert match_approved_fp({**finding, "file": "another.py"}, [record]) == record


def test_finalize_writes_complete_reports_and_not_scanned_section(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    _source(repo, "app.py", "value = eval(user_value)\n")
    intermediate = tmp_path / "intermediate.json"
    intermediate.write_text(json.dumps({
        "findings": [{
            "id": "SA-001", "tool": "bandit", "rule_id": "B307",
            "title": "Use of eval", "file": "app.py", "line_start": 1, "line_end": 1,
            "severity": "medium", "confidence": "high", "cwe": "CWE-95",
            "message": "Use of eval detected.", "snippet": "value = eval(user_value)",
            "sources": ["bandit"], "verdict": "unvalidated", "evidence": "",
            "stride": "", "status": "pending",
        }],
        "not_scanned": [{"tool": "pip-audit", "target": "requirements.txt", "reason": "not installed"}],
    }), encoding="utf-8")
    findings, md, js = finalize_intermediate(
        intermediate, repo / "security_reports", repo,
        fp_store=repo / "security_agent" / "false_positives.json")
    report = md.read_text(encoding="utf-8")
    data = json.loads(js.read_text(encoding="utf-8"))
    item = findings[0]
    assert item["verdict"] == "actionable"
    assert item["stride"] == "Elevation of Privilege"
    assert item["status"] == "pending"
    assert item["potential_impact"] and item["recommended_remediation"]
    assert "Not scanned" in report and "pip-audit" in report
    assert "STRIDE" in report and "Confidence" in report
    assert data["findings"][0]["id"] == "SA-001"


def test_report_writer_refuses_output_outside_security_reports(tmp_path):
    import pytest
    with pytest.raises(ValueError):
        write_reports([], [], tmp_path / "elsewhere", tmp_path)


def test_dependency_finding_reads_requirements_context(tmp_path):
    _source(tmp_path, "requirements.txt", "Flask==3.1.0\nWerkzeug==3.1.3\n")
    result = validate_finding({
        "tool": "pip-audit", "sources": ["pip-audit"], "rule_id": "PYSEC-2026-1",
        "title": "Vulnerable dependency: Flask 3.1.0", "file": "requirements.txt",
        "line_start": 1, "line_end": 1, "message": "Fix versions: none published",
    }, tmp_path)
    assert result["verdict"] == "actionable"
    assert "requirements" not in result["reasoning"].lower()
    assert "Flask==3.1.0" in result["context"]


def test_member4_approve_fp_cli_command_writes_only_after_human_command(tmp_path):
    from security_agent.m4_cli import main
    repo = tmp_path / "repo"
    (repo / "security_agent").mkdir(parents=True)
    report_dir = repo / "security_reports"
    report_dir.mkdir()
    intermediate = report_dir / "intermediate.json"
    intermediate.write_text(json.dumps({"findings": [{
        "id": "SA-009", "rule_id": "B101", "file": "tests/test_demo.py",
        "snippet": "assert True",
    }]}), encoding="utf-8")
    store = repo / "security_agent" / "false_positives.json"
    assert not store.exists()
    code = main([
        "approve-fp", "--input", str(intermediate), "--finding-id", "SA-009",
        "--approved-by", "Reviewer", "--scope", "file",
        "--reason", "This assertion is only test code.", "--repo", str(repo),
    ])
    assert code == 0
    records = json.loads(store.read_text(encoding="utf-8"))
    assert records[0]["approved_by"] == "Reviewer"
    assert records[0]["fingerprint"]


def test_member4_pipeline_cli_generates_both_final_reports(tmp_path, monkeypatch):
    import subprocess
    import security_agent.scanners.bandit_scanner as bandit_module
    from security_agent.m4_cli import main

    repo = tmp_path / "repo"
    repo.mkdir()
    def git(*args):
        subprocess.run(
            ["git", "-c", "user.name=Test", "-c", "user.email=test@example.com", *args],
            cwd=repo, check=True, capture_output=True, text=True,
        )
    git("init", "-q")
    (repo / "app.py").write_text("value = 1\n", encoding="utf-8")
    git("add", "-A")
    git("commit", "-qm", "base")
    base = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()
    (repo / "app.py").write_text("value = 1\nvalue2 = 2\n", encoding="utf-8")
    git("commit", "-qam", "change")
    monkeypatch.setattr(bandit_module, "tool_command", lambda *args: None)
    out = repo / "security_reports"
    result = main(["pipeline", "--base", base, "--head", "HEAD", "--repo", str(repo)])
    assert result == 0
    assert (out / "intermediate.json").is_file()
    assert (out / "report.md").is_file()
    assert (out / "report.json").is_file()
    assert "Not scanned" in (out / "report.md").read_text(encoding="utf-8")
    assert not (repo / "security_agent" / "false_positives.json").exists()


# --------------------------------------------------------------------------------------
# Additional coverage: secret validation, STRIDE wording, report layout, rule-scope guard
# --------------------------------------------------------------------------------------

def test_hardcoded_secret_literal_is_actionable(tmp_path):
    _source(tmp_path, "cfg.py", 'DB_PASSWORD = "hunter2-prod-pass"\n')
    result = validate_finding({"file": "cfg.py", "line_start": 1, "line_end": 1, "rule_id": "B105"}, tmp_path)
    assert result["verdict"] == "actionable"


def test_descriptive_sentence_under_secret_named_key_is_likely_false_positive(tmp_path):
    _source(tmp_path, "texts.py", (
        'IMPACT = {\n'
        '    "hardcoded_secret": "Credentials may be recovered from source code and reused to access data.",\n'
        '}\n'))
    result = validate_finding({"file": "texts.py", "line_start": 1, "line_end": 3, "rule_id": "B105"}, tmp_path)
    assert result["verdict"] == "likely_false_positive"
    assert "descriptive sentence" in result["reasoning"]


def test_secret_from_environment_without_fallback_is_likely_false_positive(tmp_path):
    _source(tmp_path, "env.py", 'import os\nSECRET_KEY = os.environ["SECRET_KEY"]\n')
    result = validate_finding({"file": "env.py", "line_start": 2, "line_end": 2, "rule_id": "B105"}, tmp_path)
    assert result["verdict"] == "likely_false_positive"


def test_debug_stride_explanation_is_about_debug_not_credentials():
    result = map_stride({"rule_id": "B201", "cwe": "CWE-94"})
    assert result["stride"] == "Information Disclosure"
    assert "debug" in result["stride_reason"].lower()
    fallback = map_stride({"rule_id": "X1", "cwe": "CWE-489"})
    assert "debug" in fallback["stride_reason"].lower()
    assert "credential" not in fallback["stride_reason"].lower()


def _finding(**kw):
    base = {"id": "SA-001", "title": "Title", "file": "app.py", "line_start": 1, "line_end": 1,
            "severity": "high", "confidence": "high", "verdict": "actionable", "status": "pending",
            "rule_id": "B608", "cwe": "CWE-89", "stride": "Tampering", "stride_reason": "why",
            "evidence": "because", "potential_impact": "impact", "recommended_remediation": "fix",
            "sources": ["bandit"]}
    base.update(kw)
    return base


def test_report_puts_review_items_first_and_collapses_false_positives(tmp_path):
    repo = tmp_path
    items = [
        _finding(id="SA-001", title="noise", verdict="likely_false_positive", severity="low"),
        _finding(id="SA-002", title="real issue"),
        _finding(id="SA-003", title="approved", status="suppressed (human-approved)",
                 approved_by="Reviewer", suppression_reason="safe", suppression_scope="file"),
    ]
    md, js = write_reports(items, [], repo / "security_reports", repo)
    text = md.read_text(encoding="utf-8")
    assert text.index("## Findings requiring review") < text.index("## Suppressed (human-approved)") \
        < text.index("## Likely false positives")
    assert "### SA-002" in text
    assert "<details>" in text and "SA-001" in text.split("## Likely false positives")[1]
    assert "1 finding(s) (SA-001)" in text
    assert "Approved by:** Reviewer" in text
    summary = json.loads(js.read_text(encoding="utf-8"))["summary"]
    assert summary["total"] == 3 and summary["suppressed"] == 1
    assert summary["by_verdict"]["likely_false_positive"] == 1


def test_report_escapes_html_and_fences_code_context(tmp_path):
    items = [_finding(title="<img src=x onerror=alert(1)>", message="<script>x</script>",
                      context="x = '''```'''\n<b>code</b>")]
    md, _ = write_reports(items, [], tmp_path / "security_reports", tmp_path)
    text = md.read_text(encoding="utf-8")
    assert "<img" not in text and "<script>" not in text
    assert "&lt;img src=x" in text
    assert "````" in text  # fence is longer than the backticks inside the code


def test_report_lists_scanner_status_and_review_window(tmp_path):
    md, js = write_reports(
        [], [{"tool": "pip-audit", "target": "requirements.txt", "reason": "tool missing"}],
        tmp_path / "security_reports", tmp_path,
        scanner_statuses=[{"name": "bandit", "status": "failed", "message": "timeout"}],
        meta={"base": "aaa", "head": "bbb"})
    text = md.read_text(encoding="utf-8")
    assert "## Scanner status" in text and "| bandit | failed | timeout |" in text
    assert "`aaa` → `bbb`" in text
    assert "Not scanned" in text and "tool missing" in text
    data = json.loads(js.read_text(encoding="utf-8"))
    assert data["scanner_statuses"][0]["status"] == "failed"
    assert data["meta"]["head"] == "bbb"


def test_rule_scope_requires_explicit_confirmation(tmp_path, capsys):
    from security_agent.m4_cli import main
    repo = tmp_path / "repo"
    (repo / "security_agent").mkdir(parents=True)
    inter = repo / "security_reports" / "intermediate.json"
    inter.parent.mkdir()
    inter.write_text(json.dumps({"findings": [{"id": "SA-001", "rule_id": "B101",
                                               "file": "t.py", "snippet": "assert x"}]}), encoding="utf-8")
    args = ["approve-fp", "--input", str(inter), "--finding-id", "SA-001", "--approved-by", "R",
            "--scope", "rule", "--reason", "tests only", "--repo", str(repo)]
    assert main(args) == 2
    assert "--confirm-rule-scope" in capsys.readouterr().err
    assert not (repo / "security_agent" / "false_positives.json").exists()
    assert main(args + ["--confirm-rule-scope"]) == 0
    assert json.loads((repo / "security_agent" / "false_positives.json").read_text())[0]["scope"] == "rule"


def test_unapproved_or_incomplete_records_never_suppress():
    finding = {"rule_id": "B608", "file": "app.py", "snippet": "q"}
    for bad in ({"approved_by": "", "reason": "x"}, {"approved_by": "A", "reason": ""},
                {"approved_by": "A", "reason": "x", "date": "not-a-date"},
                {"approved_by": "A", "reason": "x", "scope": "everywhere"}):
        record = {"scope": "file", "rule_id": "B608", "file": "app.py", "fingerprint": fingerprint(finding),
                  "reason": "ok", "approved_by": "A", "date": "2026-01-01", **bad}
        assert match_approved_fp(finding, [record]) is None


def test_file_scoped_approval_does_not_match_other_file_or_changed_code():
    finding = {"rule_id": "B608", "file": "app.py", "snippet": "q = 1"}
    rec = {"scope": "file", "rule_id": "B608", "file": "app.py", "fingerprint": fingerprint(finding),
           "reason": "safe", "approved_by": "R", "date": "2026-01-01"}
    assert match_approved_fp(finding, [rec]) == rec
    assert match_approved_fp({**finding, "file": "other.py"}, [rec]) is None
    assert match_approved_fp({**finding, "snippet": "q = 2"}, [rec]) is None


def test_pipeline_does_not_modify_source_files(tmp_path, monkeypatch):
    import hashlib
    import subprocess
    import security_agent.scanners.bandit_scanner as bandit_module
    from security_agent.m4_cli import main

    repo = tmp_path / "repo"
    repo.mkdir()
    def git(*a):
        subprocess.run(["git", "-c", "user.name=T", "-c", "user.email=t@e.x", *a], cwd=repo, check=True,
                       capture_output=True, text=True)
    git("init", "-q")
    (repo / "app.py").write_text("value = 1\n", encoding="utf-8")
    git("add", "-A"); git("commit", "-qm", "base")
    base = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()
    (repo / "app.py").write_text("value = 1\nvalue2 = 2\n", encoding="utf-8")
    git("commit", "-qam", "change")
    before = hashlib.sha256((repo / "app.py").read_bytes()).hexdigest()
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()
    monkeypatch.setattr(bandit_module, "tool_command", lambda *a: None)
    assert main(["pipeline", "--base", base, "--head", "HEAD", "--repo", str(repo)]) == 0
    assert hashlib.sha256((repo / "app.py").read_bytes()).hexdigest() == before
    assert subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip() == head
    assert subprocess.check_output(["git", "status", "--porcelain"], cwd=repo, text=True).split() == ["??", "security_reports/"]


def test_pipeline_rejects_output_directory_outside_security_reports(tmp_path, capsys):
    from security_agent.m4_cli import main
    code = main(["pipeline", "--base", "HEAD", "--head", "HEAD", "--repo", str(tmp_path), "--out", str(tmp_path / "x")])
    assert code == 2


def test_report_groups_likely_false_positives_by_file_and_rule(tmp_path):
    items = [_finding(id=f"SA-{n:03d}", verdict="likely_false_positive", severity="low", file="tests/t.py",
                      rule_id="B101", line_start=n, line_end=n) for n in range(1, 4)]
    md, _ = write_reports(items, [], tmp_path / "security_reports", tmp_path)
    section = md.read_text(encoding="utf-8").split("## Likely false positives")[1]
    assert section.count("tests/t.py</code> · B101 · 3 finding(s) (SA-001, SA-002, SA-003)") == 1


def test_plain_word_under_secret_named_key_is_not_called_actionable(tmp_path):
    _source(tmp_path, "levels.py", 'BASE = {\n    "secret_level": "medium",\n}\n')
    result = validate_finding({"file": "levels.py", "line_start": 1, "line_end": 3, "rule_id": "B105"}, tmp_path)
    assert result["verdict"] == "needs_review"


def test_mixed_case_literal_password_is_actionable(tmp_path):
    _source(tmp_path, "cfg.py", 'admin_password = "Winter2026"\n')
    result = validate_finding({"file": "cfg.py", "line_start": 1, "line_end": 1, "rule_id": "B105"}, tmp_path)
    assert result["verdict"] == "actionable"


# ---------------------------------------------------------------------------
# Regression tests: a safe call near an unsafe one must not hide the unsafe finding.
# The verdict is decided from the lines the scanner reported, not from the whole window.
# ---------------------------------------------------------------------------
import pytest


def _verdict(tmp_path, code, line, rule, line_end=None):
    _source(tmp_path, "mod.py", code)
    finding = {"file": "mod.py", "line_start": line, "rule_id": rule}
    if line_end:
        finding["line_end"] = line_end
    return validate_finding(finding, tmp_path)


YAML_SAFE_THEN_UNSAFE = '''import yaml

def load_config(text):
    return yaml.safe_load(text)

def load_user_yaml(data):
    return yaml.load(data)
'''

YAML_UNSAFE_THEN_SAFE = '''import yaml

def load_user_yaml(data):
    return yaml.load(data)

def load_config(text):
    return yaml.safe_load(text)
'''


def test_unsafe_yaml_load_next_to_safe_load_is_actionable(tmp_path):
    result = _verdict(tmp_path, YAML_SAFE_THEN_UNSAFE, 7, "B506")
    assert result["verdict"] == "actionable"
    assert "safe_load call nearby does not make this call safe" in result["reasoning"]


def test_unsafe_yaml_load_before_safe_load_is_actionable(tmp_path):
    assert _verdict(tmp_path, YAML_UNSAFE_THEN_SAFE, 4, "B506")["verdict"] == "actionable"


def test_safe_yaml_call_is_still_a_false_positive(tmp_path):
    assert _verdict(tmp_path, YAML_SAFE_THEN_UNSAFE, 4, "B506")["verdict"] == "likely_false_positive"
    assert _verdict(tmp_path, YAML_UNSAFE_THEN_SAFE, 7, "B506")["verdict"] == "likely_false_positive"


@pytest.mark.parametrize("call,expected", [
    ("yaml.load(data, Loader=yaml.SafeLoader)", "likely_false_positive"),
    ("yaml.load(data, yaml.SafeLoader)", "likely_false_positive"),
    ("yaml.load(data, Loader=yaml.CSafeLoader)", "likely_false_positive"),
    ("yaml.load(data, Loader=yaml.FullLoader)", "actionable"),
    ("yaml.load(data, Loader=yaml.Loader)", "actionable"),
    ("yaml.unsafe_load(data)", "actionable"),
    ("yaml.load_all(data)", "actionable"),
    ("yaml.safe_load(data)", "likely_false_positive"),
])
def test_yaml_loader_argument_decides_the_verdict(tmp_path, call, expected):
    code = f"import yaml\n\ndef f(data):\n    return {call}\n"
    assert _verdict(tmp_path, code, 4, "B506")["verdict"] == expected


def test_unsafe_yaml_load_on_the_same_line_as_safe_load_is_actionable(tmp_path):
    code = "import yaml\na, b = yaml.safe_load(x), yaml.load(y)\n"
    assert _verdict(tmp_path, code, 2, "B506")["verdict"] == "actionable"


def test_yaml_mentioned_only_in_a_comment_is_not_treated_as_a_call(tmp_path):
    code = "import yaml\n# never use yaml.load(data) here\nvalue = parse(data)\n"
    assert _verdict(tmp_path, code, 3, "B506")["verdict"] == "needs_review"


EVAL_LITERAL_THEN_UNSAFE = '''import ast

def parse_number(text):
    return ast.literal_eval(text)

def run_user_expr(expr):
    return eval(expr)
'''

EVAL_UNSAFE_THEN_LITERAL = '''import ast

def run_user_expr(expr):
    return eval(expr)

def parse_number(text):
    return ast.literal_eval(text)
'''


def test_unsafe_eval_next_to_literal_eval_is_actionable(tmp_path):
    result = _verdict(tmp_path, EVAL_LITERAL_THEN_UNSAFE, 7, "B307")
    assert result["verdict"] == "actionable"
    assert _verdict(tmp_path, EVAL_UNSAFE_THEN_LITERAL, 4, "B307")["verdict"] == "actionable"


def test_literal_eval_alone_is_still_a_false_positive(tmp_path):
    assert _verdict(tmp_path, EVAL_LITERAL_THEN_UNSAFE, 4, "B307")["verdict"] == "likely_false_positive"
    assert _verdict(tmp_path, EVAL_UNSAFE_THEN_LITERAL, 7, "B307")["verdict"] == "likely_false_positive"


def test_eval_and_literal_eval_on_the_same_line_is_actionable(tmp_path):
    code = "import ast\nx, y = ast.literal_eval(a), eval(b)\n"
    result = _verdict(tmp_path, code, 2, "B307")
    assert result["verdict"] == "actionable"
    assert "does not make the eval() call safe" in result["reasoning"]


def test_eval_in_a_comment_or_a_method_named_eval_is_not_an_unsafe_call(tmp_path):
    assert _verdict(tmp_path, "import ast\n# eval(x) is dangerous\nv = ast.literal_eval(s)\n", 2, "B307")["verdict"] == "needs_review"
    assert _verdict(tmp_path, "model.eval()\n", 1, "B307")["verdict"] == "needs_review"


def test_multiline_eval_span_is_checked_through_line_end(tmp_path):
    code = "import ast\nresult = ast.literal_eval(\n    text) + eval(\n    expr)\n"
    assert _verdict(tmp_path, code, 2, "B307", line_end=4)["verdict"] == "actionable"


# Same root cause in two other classes: a safe call nearby must not clear an unsafe flagged line.

def test_dynamic_sql_next_to_a_parameterized_query_is_not_a_false_positive(tmp_path):
    code = '''from flask import request

def by_id(uid):
    return db.execute("SELECT * FROM users WHERE id = ?", (uid,))

def search():
    q = request.args.get("q")
    sql = f"SELECT * FROM users WHERE name = '{q}'"
    return db.execute(sql)
'''
    assert _verdict(tmp_path, code, 8, "B608")["verdict"] == "actionable"
    assert _verdict(tmp_path, code, 4, "B608")["verdict"] == "likely_false_positive"


def test_percent_formatted_sql_is_detected_as_dynamic(tmp_path):
    code = '''from flask import request

def find():
    name = request.args.get("name")
    sql = "SELECT * FROM users WHERE name = '%s'" % name
    return db.execute(sql)
'''
    assert _verdict(tmp_path, code, 5, "B608")["verdict"] == "actionable"


def test_shell_command_next_to_a_list_form_command_is_not_a_false_positive(tmp_path):
    code = '''import subprocess
from flask import request

def version():
    return subprocess.run(["git", "--version"])

def ping():
    host = request.args.get("host")
    return subprocess.run("ping " + host, shell=True)
'''
    assert _verdict(tmp_path, code, 9, "B602")["verdict"] == "actionable"
    assert _verdict(tmp_path, code, 5, "B603")["verdict"] == "likely_false_positive"


# --- SQL / shell=True built from a function parameter ------------------------------------------

import pytest


@pytest.mark.parametrize("code", [
    'def f(u):\n    c.execute("SELECT * FROM t WHERE n=\'%s\'" % u)\n',
    'def f(u):\n    c.execute(f"SELECT * FROM t WHERE n=\'{u}\'")\n',
    'def f(u):\n    c.execute("SELECT * FROM t WHERE n=" + u)\n',
    'def f(u):\n    c.execute("SELECT * FROM t WHERE n={}".format(u))\n',
])
def test_sql_built_from_a_function_parameter_is_actionable(tmp_path, code):
    result = _verdict(tmp_path, code, 2, "B608")
    assert result["verdict"] == "actionable"
    assert "function parameter" in result["reasoning"]


@pytest.mark.parametrize("code,line", [
    ('def f(u):\n    k = 5\n    c.execute("SELECT * FROM t WHERE n=%d" % k)\n', 3),
    ('def f(name):\n    x = 1\n    c.execute("SELECT * FROM t WHERE name=%d" % x)\n', 3),  # name only inside the literal
    ('T = "a"\nc.execute("SELECT * FROM " + T)\n', 2),
])
def test_sql_not_tied_to_a_parameter_stays_needs_review(tmp_path, code, line):
    assert _verdict(tmp_path, code, line, "B608")["verdict"] == "needs_review"


def test_parameterized_sql_with_a_function_parameter_is_still_a_false_positive(tmp_path):
    code = 'def f(u):\n    c.execute("SELECT * FROM t WHERE n=?", (u,))\n'
    assert _verdict(tmp_path, code, 2, "B608")["verdict"] == "likely_false_positive"


@pytest.mark.parametrize("call", ['"ls " + u', 'f"ls {u}"'])
def test_shell_true_command_built_from_a_function_parameter_is_actionable(tmp_path, call):
    code = f"import subprocess\ndef f(u):\n    subprocess.call({call}, shell=True)\n"
    result = _verdict(tmp_path, code, 3, "B602")
    assert result["verdict"] == "actionable"
    assert "function parameter" in result["reasoning"]


@pytest.mark.parametrize("code,rule,expected", [
    ('import subprocess\ndef f(u):\n    subprocess.call("ls -l", shell=True)\n', "B602", "needs_review"),
    ('import subprocess\ndef f(u):\n    d = "x"\n    subprocess.call("ls " + d, shell=True)\n', "B602", "needs_review"),
    ('import subprocess\ndef f(u):\n    subprocess.call(["ls", u], shell=True)\n', "B602", "needs_review"),
    ('import subprocess\ndef f(u):\n    subprocess.call(["ls", u])\n', "B603", "likely_false_positive"),
])
def test_shell_findings_without_parameter_evidence_are_not_promoted(tmp_path, code, rule, expected):
    line = len(code.splitlines())
    assert _verdict(tmp_path, code, line, rule)["verdict"] == expected


# --- remediation text follows the rule, not a misleading CWE -----------------------------------

def test_eval_rule_with_cwe_78_gets_eval_remediation_not_shell_text():
    from security_agent.classify import classify
    finding = {"rule_id": "B307", "cwe": "CWE-78", "verdict": "actionable", "severity": "high",
               "confidence": "high", "sources": ["bandit"], "tool": "bandit", "evidence": "x"}
    assert classify(finding) == "unsafe_eval"
    from security_agent.finalize import REMEDIATION
    assert "shell=True" not in REMEDIATION["unsafe_eval"]
    assert classify({"rule_id": "B201", "cwe": "CWE-94"}) == "debug_enabled"
    assert classify({"rule_id": "B602", "cwe": "CWE-78"}) == "command_injection"
    assert classify({"rule_id": "PYSEC-2023-62", "cwe": "CWE-1395"}) == "dependency_vulnerability"
