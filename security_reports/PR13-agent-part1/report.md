# Security Review Report

Reviewed changes: `970baae` → `c6ab2bf` · generated 2026-12-12T20:42:35+00:00

> This report is advisory. Nothing here was changed, committed or merged by the agent: every finding needs a human decision.

## Summary

| Total | Actionable | Needs review | Likely false positive | Suppressed (human-approved) | Pending human review |
|---|---|---|---|---|---|
| 72 | 0 | 4 | 68 | 0 | 72 |

## Scanner status

| Scanner | Status | Message |
|---|---|---|
| bandit | ok | scanned 16 file(s) |
| pip-audit | ok | not run: requirements.txt not changed |

## Not scanned

- **pip-audit** (requirements.txt): requirements.txt not changed

## Findings requiring review

### SA-001 — blacklist
- **File and lines:** `security_agent/diff.py:5`
- **Rule / CWE:** B404 / CWE-78
- **Reported by:** bandit
- **Severity:** unknown
- **Confidence:** low
- **Verdict:** needs_review
- **Human-review status:** pending
- **STRIDE:** Elevation of Privilege — OS command injection can execute attacker-selected commands with the application's privileges.
- **Potential impact:** An attacker may execute operating-system commands with the privileges of the application process.
- **Recommended remediation:** Avoid shell=True; pass a fixed executable and argument list, validate arguments, and apply least privilege.

**Evidence and explanation:**

No contextual rule is available for this finding type; human review is required.
Severity rationale: The source context is insufficient to determine reliable impact.
Confidence rationale: The evidence is incomplete or ambiguous; a human reviewer must decide.

**Code context reviewed:**

```
"""Find which files and lines a PR changed (git diff --unified=0 BASE...HEAD)."""
from __future__ import annotations

import re
import subprocess
from typing import Dict, List, Tuple

LineRange = Tuple[int, int]  # inclusive (start, end), 1-based, in the NEW file

HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")
```

**Scanner explanation:** Consider possible security implications associated with the subprocess module.

### SA-002 — subprocess without shell equals true
- **File and lines:** `security_agent/diff.py:87-90`
- **Rule / CWE:** B603 / CWE-78
- **Reported by:** bandit
- **Severity:** unknown
- **Confidence:** low
- **Verdict:** needs_review
- **Human-review status:** pending
- **STRIDE:** Elevation of Privilege — OS command injection can execute attacker-selected commands with the application's privileges.
- **Potential impact:** An attacker may execute operating-system commands with the privileges of the application process.
- **Recommended remediation:** Avoid shell=True; pass a fixed executable and argument list, validate arguments, and apply least privilege.

**Evidence and explanation:**

The command arguments or shell setting are not sufficiently clear in the surrounding code.
Severity rationale: The source context is insufficient to determine reliable impact.
Confidence rationale: The evidence is incomplete or ambiguous; a human reviewer must decide.

**Code context reviewed:**

```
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
```

**Scanner explanation:** subprocess call - check for execution of untrusted input.

### SA-003 — blacklist
- **File and lines:** `security_agent/scanners/bandit_scanner.py:5`
- **Rule / CWE:** B404 / CWE-78
- **Reported by:** bandit
- **Severity:** unknown
- **Confidence:** low
- **Verdict:** needs_review
- **Human-review status:** pending
- **STRIDE:** Elevation of Privilege — OS command injection can execute attacker-selected commands with the application's privileges.
- **Potential impact:** An attacker may execute operating-system commands with the privileges of the application process.
- **Recommended remediation:** Avoid shell=True; pass a fixed executable and argument list, validate arguments, and apply least privilege.

**Evidence and explanation:**

No contextual rule is available for this finding type; human review is required.
Severity rationale: The source context is insufficient to determine reliable impact.
Confidence rationale: The evidence is incomplete or ambiguous; a human reviewer must decide.

**Code context reviewed:**

```
"""Run Bandit on the changed Python files."""
from __future__ import annotations

import json
import subprocess
from typing import Any, Dict, List, Sequence, Tuple

from ..models import SCANNER_FAILED, SCANNER_OK, SCANNER_UNAVAILABLE, ScannerStatus
from . import tail, tool_command

```

**Scanner explanation:** Consider possible security implications associated with the subprocess module.

### SA-004 — blacklist
- **File and lines:** `security_agent/scanners/pip_audit_scanner.py:5`
- **Rule / CWE:** B404 / CWE-78
- **Reported by:** bandit
- **Severity:** unknown
- **Confidence:** low
- **Verdict:** needs_review
- **Human-review status:** pending
- **STRIDE:** Elevation of Privilege — OS command injection can execute attacker-selected commands with the application's privileges.
- **Potential impact:** An attacker may execute operating-system commands with the privileges of the application process.
- **Recommended remediation:** Avoid shell=True; pass a fixed executable and argument list, validate arguments, and apply least privilege.

**Evidence and explanation:**

No contextual rule is available for this finding type; human review is required.
Severity rationale: The source context is insufficient to determine reliable impact.
Confidence rationale: The evidence is incomplete or ambiguous; a human reviewer must decide.

**Code context reviewed:**

```
"""Run pip-audit on requirements.txt (only called when requirements.txt changed)."""
from __future__ import annotations

import json
import subprocess
from typing import Any, Dict, List, Tuple

from ..models import SCANNER_FAILED, SCANNER_OK, SCANNER_UNAVAILABLE, ScannerStatus
from . import tail, tool_command

```

**Scanner explanation:** Consider possible security implications associated with the subprocess module.

## Likely false positives

68 finding(s) look safe from the surrounding code. Expand to check the reasoning; approve one with `approve-fp` only after you agree.

<details>
<summary><code>tests/test_agent_cli.py</code> · B404 · 1 finding(s) (SA-005) · blacklist</summary>

<details>
<summary>SA-005 — blacklist · `tests/test_agent_cli.py:2` · B404</summary>

- **File and lines:** `tests/test_agent_cli.py:2`
- **Rule / CWE:** B404 / CWE-78
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
- **Human-review status:** pending
- **STRIDE:** Elevation of Privilege — OS command injection can execute attacker-selected commands with the application's privileges.
- **Potential impact:** An attacker may execute operating-system commands with the privileges of the application process.
- **Recommended remediation:** Avoid shell=True; pass a fixed executable and argument list, validate arguments, and apply least privilege.

**Evidence and explanation:**

The finding is in test-only code; confirm it is not shipped in production.
Severity rationale: Context indicates the reported pattern is likely safe, so impact is rated low pending human confirmation.
Confidence rationale: The contextual evidence supports a likely false-positive verdict, not a confirmed vulnerability.

**Code context reviewed:**

```
import json
import subprocess

from security_agent.cli import main


def _git(repo, *args):
```

**Scanner explanation:** Consider possible security implications associated with the subprocess module.

</details>

</details>

<details>
<summary><code>tests/test_agent_cli.py</code> · B607 · 2 finding(s) (SA-006, SA-007) · start process with partial path</summary>

<details>
<summary>SA-006 — start process with partial path · `tests/test_agent_cli.py:8-9` · B607</summary>

- **File and lines:** `tests/test_agent_cli.py:8-9`
- **Rule / CWE:** B607 / CWE-78
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
- **Human-review status:** pending
- **STRIDE:** Elevation of Privilege — OS command injection can execute attacker-selected commands with the application's privileges.
- **Potential impact:** An attacker may execute operating-system commands with the privileges of the application process.
- **Recommended remediation:** Avoid shell=True; pass a fixed executable and argument list, validate arguments, and apply least privilege.

**Evidence and explanation:**

The finding is in test-only code; confirm it is not shipped in production.
Severity rationale: Context indicates the reported pattern is likely safe, so impact is rated low pending human confirmation.
Confidence rationale: The contextual evidence supports a likely false-positive verdict, not a confirmed vulnerability.

**Code context reviewed:**

```

from security_agent.cli import main


def _git(repo, *args):
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *args],
                   cwd=repo, check=True, capture_output=True, text=True)


def test_cli_writes_intermediate_json_and_reports_unscanned(tmp_path, monkeypatch):
    import security_agent.scanners.bandit_scanner as bandit_mod
```

**Scanner explanation:** Starting a process with a partial executable path Also reported by: bandit B603.

</details>

<details>
<summary>SA-007 — start process with partial path · `tests/test_agent_cli.py:22` · B607</summary>

- **File and lines:** `tests/test_agent_cli.py:22`
- **Rule / CWE:** B607 / CWE-78
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
- **Human-review status:** pending
- **STRIDE:** Elevation of Privilege — OS command injection can execute attacker-selected commands with the application's privileges.
- **Potential impact:** An attacker may execute operating-system commands with the privileges of the application process.
- **Recommended remediation:** Avoid shell=True; pass a fixed executable and argument list, validate arguments, and apply least privilege.

**Evidence and explanation:**

The finding is in test-only code; confirm it is not shipped in production.
Severity rationale: Context indicates the reported pattern is likely safe, so impact is rated low pending human confirmation.
Confidence rationale: The contextual evidence supports a likely false-positive verdict, not a confirmed vulnerability.

**Code context reviewed:**

```
    repo.mkdir()
    _git(repo, "init", "-q")
    (repo / "a.py").write_text("x = 1\n")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "base")
    base = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()
    (repo / "a.py").write_text("x = 1\ny = 2\n")
    _git(repo, "commit", "-qam", "change")

    out = tmp_path / "reports"
    assert main(["--base", base, "--head", "HEAD", "--out", str(out), "--repo", str(repo)]) == 0
```

**Scanner explanation:** Starting a process with a partial executable path Also reported by: bandit B603.

</details>

</details>

<details>
<summary><code>tests/test_agent_cli.py</code> · B101 · 6 finding(s) (SA-008, SA-009, SA-010, SA-011, SA-012, SA-013) · assert used</summary>

<details>
<summary>SA-008 — assert used · `tests/test_agent_cli.py:27` · B101</summary>

- **File and lines:** `tests/test_agent_cli.py:27`
- **Rule / CWE:** B101 / CWE-703
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
- **Human-review status:** pending
- **STRIDE:** Unmapped — No reliable STRIDE category can be assigned from the available finding evidence.
- **Potential impact:** The impact cannot be determined from the available evidence and requires human review.
- **Recommended remediation:** Have a reviewer inspect the source context and determine a weakness-specific remediation before release.

**Evidence and explanation:**

The finding is in test-only code; confirm it is not shipped in production.
Severity rationale: Context indicates the reported pattern is likely safe, so impact is rated low pending human confirmation.
Confidence rationale: The contextual evidence supports a likely false-positive verdict, not a confirmed vulnerability.

**Code context reviewed:**

```
    base = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()
    (repo / "a.py").write_text("x = 1\ny = 2\n")
    _git(repo, "commit", "-qam", "change")

    out = tmp_path / "reports"
    assert main(["--base", base, "--head", "HEAD", "--out", str(out), "--repo", str(repo)]) == 0

    data = json.loads((out / "intermediate.json").read_text(encoding="utf-8"))
    assert data["findings"] == []
    statuses = {s["name"]: s["status"] for s in data["scanner_statuses"]}
    assert statuses["bandit"] == "unavailable"
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-009 — assert used · `tests/test_agent_cli.py:30` · B101</summary>

- **File and lines:** `tests/test_agent_cli.py:30`
- **Rule / CWE:** B101 / CWE-703
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
- **Human-review status:** pending
- **STRIDE:** Unmapped — No reliable STRIDE category can be assigned from the available finding evidence.
- **Potential impact:** The impact cannot be determined from the available evidence and requires human review.
- **Recommended remediation:** Have a reviewer inspect the source context and determine a weakness-specific remediation before release.

**Evidence and explanation:**

The finding is in test-only code; confirm it is not shipped in production.
Severity rationale: Context indicates the reported pattern is likely safe, so impact is rated low pending human confirmation.
Confidence rationale: The contextual evidence supports a likely false-positive verdict, not a confirmed vulnerability.

**Code context reviewed:**

```

    out = tmp_path / "reports"
    assert main(["--base", base, "--head", "HEAD", "--out", str(out), "--repo", str(repo)]) == 0

    data = json.loads((out / "intermediate.json").read_text(encoding="utf-8"))
    assert data["findings"] == []
    statuses = {s["name"]: s["status"] for s in data["scanner_statuses"]}
    assert statuses["bandit"] == "unavailable"
    tools = {n["tool"] for n in data["not_scanned"]}
    assert tools == {"bandit", "pip-audit"}  # bandit missing, requirements.txt unchanged
    assert [p.name for p in out.iterdir()] == ["intermediate.json"]  # writes only its report
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-010 — assert used · `tests/test_agent_cli.py:32` · B101</summary>

- **File and lines:** `tests/test_agent_cli.py:32`
- **Rule / CWE:** B101 / CWE-703
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
- **Human-review status:** pending
- **STRIDE:** Unmapped — No reliable STRIDE category can be assigned from the available finding evidence.
- **Potential impact:** The impact cannot be determined from the available evidence and requires human review.
- **Recommended remediation:** Have a reviewer inspect the source context and determine a weakness-specific remediation before release.

**Evidence and explanation:**

The finding is in test-only code; confirm it is not shipped in production.
Severity rationale: Context indicates the reported pattern is likely safe, so impact is rated low pending human confirmation.
Confidence rationale: The contextual evidence supports a likely false-positive verdict, not a confirmed vulnerability.

**Code context reviewed:**

```
    assert main(["--base", base, "--head", "HEAD", "--out", str(out), "--repo", str(repo)]) == 0

    data = json.loads((out / "intermediate.json").read_text(encoding="utf-8"))
    assert data["findings"] == []
    statuses = {s["name"]: s["status"] for s in data["scanner_statuses"]}
    assert statuses["bandit"] == "unavailable"
    tools = {n["tool"] for n in data["not_scanned"]}
    assert tools == {"bandit", "pip-audit"}  # bandit missing, requirements.txt unchanged
    assert [p.name for p in out.iterdir()] == ["intermediate.json"]  # writes only its report


```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-011 — assert used · `tests/test_agent_cli.py:34` · B101</summary>

- **File and lines:** `tests/test_agent_cli.py:34`
- **Rule / CWE:** B101 / CWE-703
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
- **Human-review status:** pending
- **STRIDE:** Unmapped — No reliable STRIDE category can be assigned from the available finding evidence.
- **Potential impact:** The impact cannot be determined from the available evidence and requires human review.
- **Recommended remediation:** Have a reviewer inspect the source context and determine a weakness-specific remediation before release.

**Evidence and explanation:**

The finding is in test-only code; confirm it is not shipped in production.
Severity rationale: Context indicates the reported pattern is likely safe, so impact is rated low pending human confirmation.
Confidence rationale: The contextual evidence supports a likely false-positive verdict, not a confirmed vulnerability.

**Code context reviewed:**

```
    data = json.loads((out / "intermediate.json").read_text(encoding="utf-8"))
    assert data["findings"] == []
    statuses = {s["name"]: s["status"] for s in data["scanner_statuses"]}
    assert statuses["bandit"] == "unavailable"
    tools = {n["tool"] for n in data["not_scanned"]}
    assert tools == {"bandit", "pip-audit"}  # bandit missing, requirements.txt unchanged
    assert [p.name for p in out.iterdir()] == ["intermediate.json"]  # writes only its report


def test_cli_returns_2_on_bad_ref(tmp_path):
    repo = tmp_path / "r"
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-012 — assert used · `tests/test_agent_cli.py:35` · B101</summary>

- **File and lines:** `tests/test_agent_cli.py:35`
- **Rule / CWE:** B101 / CWE-703
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
- **Human-review status:** pending
- **STRIDE:** Unmapped — No reliable STRIDE category can be assigned from the available finding evidence.
- **Potential impact:** The impact cannot be determined from the available evidence and requires human review.
- **Recommended remediation:** Have a reviewer inspect the source context and determine a weakness-specific remediation before release.

**Evidence and explanation:**

The finding is in test-only code; confirm it is not shipped in production.
Severity rationale: Context indicates the reported pattern is likely safe, so impact is rated low pending human confirmation.
Confidence rationale: The contextual evidence supports a likely false-positive verdict, not a confirmed vulnerability.

**Code context reviewed:**

```
    assert data["findings"] == []
    statuses = {s["name"]: s["status"] for s in data["scanner_statuses"]}
    assert statuses["bandit"] == "unavailable"
    tools = {n["tool"] for n in data["not_scanned"]}
    assert tools == {"bandit", "pip-audit"}  # bandit missing, requirements.txt unchanged
    assert [p.name for p in out.iterdir()] == ["intermediate.json"]  # writes only its report


def test_cli_returns_2_on_bad_ref(tmp_path):
    repo = tmp_path / "r"
    repo.mkdir()
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-013 — assert used · `tests/test_agent_cli.py:42` · B101</summary>

- **File and lines:** `tests/test_agent_cli.py:42`
- **Rule / CWE:** B101 / CWE-703
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
- **Human-review status:** pending
- **STRIDE:** Unmapped — No reliable STRIDE category can be assigned from the available finding evidence.
- **Potential impact:** The impact cannot be determined from the available evidence and requires human review.
- **Recommended remediation:** Have a reviewer inspect the source context and determine a weakness-specific remediation before release.

**Evidence and explanation:**

The finding is in test-only code; confirm it is not shipped in production.
Severity rationale: Context indicates the reported pattern is likely safe, so impact is rated low pending human confirmation.
Confidence rationale: The contextual evidence supports a likely false-positive verdict, not a confirmed vulnerability.

**Code context reviewed:**

```

def test_cli_returns_2_on_bad_ref(tmp_path):
    repo = tmp_path / "r"
    repo.mkdir()
    _git(repo, "init", "-q")
    assert main(["--base", "nope", "--head", "nope", "--out", str(tmp_path / "o"), "--repo", str(repo)]) == 2
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

</details>

<details>
<summary><code>tests/test_agent_correlate.py</code> · B101 · 11 finding(s) (SA-014, SA-015, SA-016, SA-017, SA-018, SA-019, SA-020, SA-021, SA-022, SA-023, SA-024) · assert used</summary>

<details>
<summary>SA-014 — assert used · `tests/test_agent_correlate.py:16` · B101</summary>

- **File and lines:** `tests/test_agent_correlate.py:16`
- **Rule / CWE:** B101 / CWE-703
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
- **Human-review status:** pending
- **STRIDE:** Unmapped — No reliable STRIDE category can be assigned from the available finding evidence.
- **Potential impact:** The impact cannot be determined from the available evidence and requires human review.
- **Recommended remediation:** Have a reviewer inspect the source context and determine a weakness-specific remediation before release.

**Evidence and explanation:**

The finding is in test-only code; confirm it is not shipped in production.
Severity rationale: Context indicates the reported pattern is likely safe, so impact is rated low pending human confirmation.
Confidence rationale: The contextual evidence supports a likely false-positive verdict, not a confirmed vulnerability.

**Code context reviewed:**

```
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
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-015 — assert used · `tests/test_agent_correlate.py:18` · B101</summary>

- **File and lines:** `tests/test_agent_correlate.py:18`
- **Rule / CWE:** B101 / CWE-703
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
- **Human-review status:** pending
- **STRIDE:** Unmapped — No reliable STRIDE category can be assigned from the available finding evidence.
- **Potential impact:** The impact cannot be determined from the available evidence and requires human review.
- **Recommended remediation:** Have a reviewer inspect the source context and determine a weakness-specific remediation before release.

**Evidence and explanation:**

The finding is in test-only code; confirm it is not shipped in production.
Severity rationale: Context indicates the reported pattern is likely safe, so impact is rated low pending human confirmation.
Confidence rationale: The contextual evidence supports a likely false-positive verdict, not a confirmed vulnerability.

**Code context reviewed:**

```
        mk("bandit", "B608", a=10, b=10, cwe="CWE-89", sev="medium", conf="medium"),
        mk("semgrep", "sqli-rule", a=10, b=12, cwe="CWE-89", sev="high", conf="high"),
    ])
    assert len(out) == 1
    f = out[0]
    assert f.sources == ["bandit", "semgrep"]
    assert (f.line_start, f.line_end) == (10, 12)
    assert (f.severity, f.confidence) == ("high", "high")
    assert f.tool == "semgrep" and "bandit B608" in f.message


```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-016 — assert used · `tests/test_agent_correlate.py:19` · B101</summary>

- **File and lines:** `tests/test_agent_correlate.py:19`
- **Rule / CWE:** B101 / CWE-703
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
- **Human-review status:** pending
- **STRIDE:** Unmapped — No reliable STRIDE category can be assigned from the available finding evidence.
- **Potential impact:** The impact cannot be determined from the available evidence and requires human review.
- **Recommended remediation:** Have a reviewer inspect the source context and determine a weakness-specific remediation before release.

**Evidence and explanation:**

The finding is in test-only code; confirm it is not shipped in production.
Severity rationale: Context indicates the reported pattern is likely safe, so impact is rated low pending human confirmation.
Confidence rationale: The contextual evidence supports a likely false-positive verdict, not a confirmed vulnerability.

**Code context reviewed:**

```
        mk("semgrep", "sqli-rule", a=10, b=12, cwe="CWE-89", sev="high", conf="high"),
    ])
    assert len(out) == 1
    f = out[0]
    assert f.sources == ["bandit", "semgrep"]
    assert (f.line_start, f.line_end) == (10, 12)
    assert (f.severity, f.confidence) == ("high", "high")
    assert f.tool == "semgrep" and "bandit B608" in f.message


def test_rule_family_merges_when_cwe_missing():
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-017 — assert used · `tests/test_agent_correlate.py:20` · B101</summary>

- **File and lines:** `tests/test_agent_correlate.py:20`
- **Rule / CWE:** B101 / CWE-703
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
- **Human-review status:** pending
- **STRIDE:** Unmapped — No reliable STRIDE category can be assigned from the available finding evidence.
- **Potential impact:** The impact cannot be determined from the available evidence and requires human review.
- **Recommended remediation:** Have a reviewer inspect the source context and determine a weakness-specific remediation before release.

**Evidence and explanation:**

The finding is in test-only code; confirm it is not shipped in production.
Severity rationale: Context indicates the reported pattern is likely safe, so impact is rated low pending human confirmation.
Confidence rationale: The contextual evidence supports a likely false-positive verdict, not a confirmed vulnerability.

**Code context reviewed:**

```
    ])
    assert len(out) == 1
    f = out[0]
    assert f.sources == ["bandit", "semgrep"]
    assert (f.line_start, f.line_end) == (10, 12)
    assert (f.severity, f.confidence) == ("high", "high")
    assert f.tool == "semgrep" and "bandit B608" in f.message


def test_rule_family_merges_when_cwe_missing():
    out = correlate([mk("bandit", "B602"), mk("bandit", "B605")])
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-018 — assert used · `tests/test_agent_correlate.py:21` · B101</summary>

- **File and lines:** `tests/test_agent_correlate.py:21`
- **Rule / CWE:** B101 / CWE-703
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
- **Human-review status:** pending
- **STRIDE:** Unmapped — No reliable STRIDE category can be assigned from the available finding evidence.
- **Potential impact:** The impact cannot be determined from the available evidence and requires human review.
- **Recommended remediation:** Have a reviewer inspect the source context and determine a weakness-specific remediation before release.

**Evidence and explanation:**

The finding is in test-only code; confirm it is not shipped in production.
Severity rationale: Context indicates the reported pattern is likely safe, so impact is rated low pending human confirmation.
Confidence rationale: The contextual evidence supports a likely false-positive verdict, not a confirmed vulnerability.

**Code context reviewed:**

```
    assert len(out) == 1
    f = out[0]
    assert f.sources == ["bandit", "semgrep"]
    assert (f.line_start, f.line_end) == (10, 12)
    assert (f.severity, f.confidence) == ("high", "high")
    assert f.tool == "semgrep" and "bandit B608" in f.message


def test_rule_family_merges_when_cwe_missing():
    out = correlate([mk("bandit", "B602"), mk("bandit", "B605")])
    assert len(out) == 1
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-019 — assert used · `tests/test_agent_correlate.py:26` · B101</summary>

- **File and lines:** `tests/test_agent_correlate.py:26`
- **Rule / CWE:** B101 / CWE-703
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
- **Human-review status:** pending
- **STRIDE:** Unmapped — No reliable STRIDE category can be assigned from the available finding evidence.
- **Potential impact:** The impact cannot be determined from the available evidence and requires human review.
- **Recommended remediation:** Have a reviewer inspect the source context and determine a weakness-specific remediation before release.

**Evidence and explanation:**

The finding is in test-only code; confirm it is not shipped in production.
Severity rationale: Context indicates the reported pattern is likely safe, so impact is rated low pending human confirmation.
Confidence rationale: The contextual evidence supports a likely false-positive verdict, not a confirmed vulnerability.

**Code context reviewed:**

```
    assert f.tool == "semgrep" and "bandit B608" in f.message


def test_rule_family_merges_when_cwe_missing():
    out = correlate([mk("bandit", "B602"), mk("bandit", "B605")])
    assert len(out) == 1


def test_unrelated_findings_in_same_file_are_not_merged():
    out = correlate([mk("bandit", "B608", a=10, cwe="CWE-89"),
                     mk("bandit", "B324", a=11, cwe="CWE-327")])
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-020 — assert used · `tests/test_agent_correlate.py:32` · B101</summary>

- **File and lines:** `tests/test_agent_correlate.py:32`
- **Rule / CWE:** B101 / CWE-703
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
- **Human-review status:** pending
- **STRIDE:** Unmapped — No reliable STRIDE category can be assigned from the available finding evidence.
- **Potential impact:** The impact cannot be determined from the available evidence and requires human review.
- **Recommended remediation:** Have a reviewer inspect the source context and determine a weakness-specific remediation before release.

**Evidence and explanation:**

The finding is in test-only code; confirm it is not shipped in production.
Severity rationale: Context indicates the reported pattern is likely safe, so impact is rated low pending human confirmation.
Confidence rationale: The contextual evidence supports a likely false-positive verdict, not a confirmed vulnerability.

**Code context reviewed:**

```


def test_unrelated_findings_in_same_file_are_not_merged():
    out = correlate([mk("bandit", "B608", a=10, cwe="CWE-89"),
                     mk("bandit", "B324", a=11, cwe="CWE-327")])
    assert len(out) == 2


def test_same_cwe_but_non_overlapping_lines_are_not_merged():
    out = correlate([mk("bandit", "B608", a=10, cwe="CWE-89"),
                     mk("bandit", "B608", a=40, cwe="CWE-89")])
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-021 — assert used · `tests/test_agent_correlate.py:38` · B101</summary>

- **File and lines:** `tests/test_agent_correlate.py:38`
- **Rule / CWE:** B101 / CWE-703
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
- **Human-review status:** pending
- **STRIDE:** Unmapped — No reliable STRIDE category can be assigned from the available finding evidence.
- **Potential impact:** The impact cannot be determined from the available evidence and requires human review.
- **Recommended remediation:** Have a reviewer inspect the source context and determine a weakness-specific remediation before release.

**Evidence and explanation:**

The finding is in test-only code; confirm it is not shipped in production.
Severity rationale: Context indicates the reported pattern is likely safe, so impact is rated low pending human confirmation.
Confidence rationale: The contextual evidence supports a likely false-positive verdict, not a confirmed vulnerability.

**Code context reviewed:**

```


def test_same_cwe_but_non_overlapping_lines_are_not_merged():
    out = correlate([mk("bandit", "B608", a=10, cwe="CWE-89"),
                     mk("bandit", "B608", a=40, cwe="CWE-89")])
    assert len(out) == 2


def test_different_files_are_not_merged():
    out = correlate([mk("bandit", "B608", file="a.py", cwe="CWE-89"),
                     mk("bandit", "B608", file="b.py", cwe="CWE-89")])
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-022 — assert used · `tests/test_agent_correlate.py:44` · B101</summary>

- **File and lines:** `tests/test_agent_correlate.py:44`
- **Rule / CWE:** B101 / CWE-703
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
- **Human-review status:** pending
- **STRIDE:** Unmapped — No reliable STRIDE category can be assigned from the available finding evidence.
- **Potential impact:** The impact cannot be determined from the available evidence and requires human review.
- **Recommended remediation:** Have a reviewer inspect the source context and determine a weakness-specific remediation before release.

**Evidence and explanation:**

The finding is in test-only code; confirm it is not shipped in production.
Severity rationale: Context indicates the reported pattern is likely safe, so impact is rated low pending human confirmation.
Confidence rationale: The contextual evidence supports a likely false-positive verdict, not a confirmed vulnerability.

**Code context reviewed:**

```


def test_different_files_are_not_merged():
    out = correlate([mk("bandit", "B608", file="a.py", cwe="CWE-89"),
                     mk("bandit", "B608", file="b.py", cwe="CWE-89")])
    assert len(out) == 2


def test_ids_are_stable_and_sorted_by_file_then_line():
    out = correlate([mk("bandit", "B1", file="z.py", a=1), mk("bandit", "B2", file="a.py", a=9),
                     mk("bandit", "B3", file="a.py", a=2)])
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-023 — assert used · `tests/test_agent_correlate.py:50-51` · B101</summary>

- **File and lines:** `tests/test_agent_correlate.py:50-51`
- **Rule / CWE:** B101 / CWE-703
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
- **Human-review status:** pending
- **STRIDE:** Unmapped — No reliable STRIDE category can be assigned from the available finding evidence.
- **Potential impact:** The impact cannot be determined from the available evidence and requires human review.
- **Recommended remediation:** Have a reviewer inspect the source context and determine a weakness-specific remediation before release.

**Evidence and explanation:**

The finding is in test-only code; confirm it is not shipped in production.
Severity rationale: Context indicates the reported pattern is likely safe, so impact is rated low pending human confirmation.
Confidence rationale: The contextual evidence supports a likely false-positive verdict, not a confirmed vulnerability.

**Code context reviewed:**

```


def test_ids_are_stable_and_sorted_by_file_then_line():
    out = correlate([mk("bandit", "B1", file="z.py", a=1), mk("bandit", "B2", file="a.py", a=9),
                     mk("bandit", "B3", file="a.py", a=2)])
    assert [(f.id, f.file, f.line_start) for f in out] == [
        ("SA-001", "a.py", 2), ("SA-002", "a.py", 9), ("SA-003", "z.py", 1)]


def test_empty_input():
    assert correlate([]) == []
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-024 — assert used · `tests/test_agent_correlate.py:55` · B101</summary>

- **File and lines:** `tests/test_agent_correlate.py:55`
- **Rule / CWE:** B101 / CWE-703
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
- **Human-review status:** pending
- **STRIDE:** Unmapped — No reliable STRIDE category can be assigned from the available finding evidence.
- **Potential impact:** The impact cannot be determined from the available evidence and requires human review.
- **Recommended remediation:** Have a reviewer inspect the source context and determine a weakness-specific remediation before release.

**Evidence and explanation:**

The finding is in test-only code; confirm it is not shipped in production.
Severity rationale: Context indicates the reported pattern is likely safe, so impact is rated low pending human confirmation.
Confidence rationale: The contextual evidence supports a likely false-positive verdict, not a confirmed vulnerability.

**Code context reviewed:**

```
    assert [(f.id, f.file, f.line_start) for f in out] == [
        ("SA-001", "a.py", 2), ("SA-002", "a.py", 9), ("SA-003", "z.py", 1)]


def test_empty_input():
    assert correlate([]) == []
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

</details>

<details>
<summary><code>tests/test_agent_diff.py</code> · B404 · 1 finding(s) (SA-025) · blacklist</summary>

<details>
<summary>SA-025 — blacklist · `tests/test_agent_diff.py:1` · B404</summary>

- **File and lines:** `tests/test_agent_diff.py:1`
- **Rule / CWE:** B404 / CWE-78
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
- **Human-review status:** pending
- **STRIDE:** Elevation of Privilege — OS command injection can execute attacker-selected commands with the application's privileges.
- **Potential impact:** An attacker may execute operating-system commands with the privileges of the application process.
- **Recommended remediation:** Avoid shell=True; pass a fixed executable and argument list, validate arguments, and apply least privilege.

**Evidence and explanation:**

The finding is in test-only code; confirm it is not shipped in production.
Severity rationale: Context indicates the reported pattern is likely safe, so impact is rated low pending human confirmation.
Confidence rationale: The contextual evidence supports a likely false-positive verdict, not a confirmed vulnerability.

**Code context reviewed:**

```
import subprocess

import pytest

from security_agent.diff import DiffError, get_changed_lines, overlaps, parse_diff

```

**Scanner explanation:** Consider possible security implications associated with the subprocess module.

</details>

</details>

<details>
<summary><code>tests/test_agent_diff.py</code> · B101 · 12 finding(s) (SA-026, SA-027, SA-028, SA-029, SA-030, SA-031, SA-032, SA-033, SA-034, SA-035, SA-036, SA-039) · assert used</summary>

<details>
<summary>SA-026 — assert used · `tests/test_agent_diff.py:82` · B101</summary>

- **File and lines:** `tests/test_agent_diff.py:82`
- **Rule / CWE:** B101 / CWE-703
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
- **Human-review status:** pending
- **STRIDE:** Unmapped — No reliable STRIDE category can be assigned from the available finding evidence.
- **Potential impact:** The impact cannot be determined from the available evidence and requires human review.
- **Recommended remediation:** Have a reviewer inspect the source context and determine a weakness-specific remediation before release.

**Evidence and explanation:**

The finding is in test-only code; confirm it is not shipped in production.
Severity rationale: Context indicates the reported pattern is likely safe, so impact is rated low pending human confirmation.
Confidence rationale: The contextual evidence supports a likely false-positive verdict, not a confirmed vulnerability.

**Code context reviewed:**

```
+++ b/not_a_header.py
"""


def test_new_file_every_line_changed():
    assert parse_diff(NEW_FILE) == {"new_mod.py": [(1, 3)]}


def test_deleted_file_is_skipped():
    assert parse_diff(DELETED_FILE) == {}

```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-027 — assert used · `tests/test_agent_diff.py:86` · B101</summary>

- **File and lines:** `tests/test_agent_diff.py:86`
- **Rule / CWE:** B101 / CWE-703
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
- **Human-review status:** pending
- **STRIDE:** Unmapped — No reliable STRIDE category can be assigned from the available finding evidence.
- **Potential impact:** The impact cannot be determined from the available evidence and requires human review.
- **Recommended remediation:** Have a reviewer inspect the source context and determine a weakness-specific remediation before release.

**Evidence and explanation:**

The finding is in test-only code; confirm it is not shipped in production.
Severity rationale: Context indicates the reported pattern is likely safe, so impact is rated low pending human confirmation.
Confidence rationale: The contextual evidence supports a likely false-positive verdict, not a confirmed vulnerability.

**Code context reviewed:**

```
def test_new_file_every_line_changed():
    assert parse_diff(NEW_FILE) == {"new_mod.py": [(1, 3)]}


def test_deleted_file_is_skipped():
    assert parse_diff(DELETED_FILE) == {}


def test_modified_file_ranges_and_pure_deletion_ignored():
    assert parse_diff(MODIFIED) == {"app.py": [(11, 12), (32, 32)]}

```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-028 — assert used · `tests/test_agent_diff.py:90` · B101</summary>

- **File and lines:** `tests/test_agent_diff.py:90`
- **Rule / CWE:** B101 / CWE-703
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
- **Human-review status:** pending
- **STRIDE:** Unmapped — No reliable STRIDE category can be assigned from the available finding evidence.
- **Potential impact:** The impact cannot be determined from the available evidence and requires human review.
- **Recommended remediation:** Have a reviewer inspect the source context and determine a weakness-specific remediation before release.

**Evidence and explanation:**

The finding is in test-only code; confirm it is not shipped in production.
Severity rationale: Context indicates the reported pattern is likely safe, so impact is rated low pending human confirmation.
Confidence rationale: The contextual evidence supports a likely false-positive verdict, not a confirmed vulnerability.

**Code context reviewed:**

```
def test_deleted_file_is_skipped():
    assert parse_diff(DELETED_FILE) == {}


def test_modified_file_ranges_and_pure_deletion_ignored():
    assert parse_diff(MODIFIED) == {"app.py": [(11, 12), (32, 32)]}


def test_renamed_file_reported_under_new_name():
    assert parse_diff(RENAMED) == {"new_name.py": [(4, 4)]}

```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-029 — assert used · `tests/test_agent_diff.py:94` · B101</summary>

- **File and lines:** `tests/test_agent_diff.py:94`
- **Rule / CWE:** B101 / CWE-703
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
- **Human-review status:** pending
- **STRIDE:** Unmapped — No reliable STRIDE category can be assigned from the available finding evidence.
- **Potential impact:** The impact cannot be determined from the available evidence and requires human review.
- **Recommended remediation:** Have a reviewer inspect the source context and determine a weakness-specific remediation before release.

**Evidence and explanation:**

The finding is in test-only code; confirm it is not shipped in production.
Severity rationale: Context indicates the reported pattern is likely safe, so impact is rated low pending human confirmation.
Confidence rationale: The contextual evidence supports a likely false-positive verdict, not a confirmed vulnerability.

**Code context reviewed:**

```
def test_modified_file_ranges_and_pure_deletion_ignored():
    assert parse_diff(MODIFIED) == {"app.py": [(11, 12), (32, 32)]}


def test_renamed_file_reported_under_new_name():
    assert parse_diff(RENAMED) == {"new_name.py": [(4, 4)]}


def test_pure_rename_has_no_changed_lines():
    assert parse_diff(PURE_RENAME) == {}

```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-030 — assert used · `tests/test_agent_diff.py:98` · B101</summary>

- **File and lines:** `tests/test_agent_diff.py:98`
- **Rule / CWE:** B101 / CWE-703
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
- **Human-review status:** pending
- **STRIDE:** Unmapped — No reliable STRIDE category can be assigned from the available finding evidence.
- **Potential impact:** The impact cannot be determined from the available evidence and requires human review.
- **Recommended remediation:** Have a reviewer inspect the source context and determine a weakness-specific remediation before release.

**Evidence and explanation:**

The finding is in test-only code; confirm it is not shipped in production.
Severity rationale: Context indicates the reported pattern is likely safe, so impact is rated low pending human confirmation.
Confidence rationale: The contextual evidence supports a likely false-positive verdict, not a confirmed vulnerability.

**Code context reviewed:**

```
def test_renamed_file_reported_under_new_name():
    assert parse_diff(RENAMED) == {"new_name.py": [(4, 4)]}


def test_pure_rename_has_no_changed_lines():
    assert parse_diff(PURE_RENAME) == {}


def test_only_python_and_requirements_are_kept():
    assert parse_diff(IRRELEVANT) == {"requirements.txt": [(2, 2)]}

```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-031 — assert used · `tests/test_agent_diff.py:102` · B101</summary>

- **File and lines:** `tests/test_agent_diff.py:102`
- **Rule / CWE:** B101 / CWE-703
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
- **Human-review status:** pending
- **STRIDE:** Unmapped — No reliable STRIDE category can be assigned from the available finding evidence.
- **Potential impact:** The impact cannot be determined from the available evidence and requires human review.
- **Recommended remediation:** Have a reviewer inspect the source context and determine a weakness-specific remediation before release.

**Evidence and explanation:**

The finding is in test-only code; confirm it is not shipped in production.
Severity rationale: Context indicates the reported pattern is likely safe, so impact is rated low pending human confirmation.
Confidence rationale: The contextual evidence supports a likely false-positive verdict, not a confirmed vulnerability.

**Code context reviewed:**

```
def test_pure_rename_has_no_changed_lines():
    assert parse_diff(PURE_RENAME) == {}


def test_only_python_and_requirements_are_kept():
    assert parse_diff(IRRELEVANT) == {"requirements.txt": [(2, 2)]}


def test_content_lines_that_look_like_headers_are_not_misparsed():
    assert parse_diff(TRICKY_CONTENT) == {"t.py": [(1, 1)]}

```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-032 — assert used · `tests/test_agent_diff.py:106` · B101</summary>

- **File and lines:** `tests/test_agent_diff.py:106`
- **Rule / CWE:** B101 / CWE-703
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
- **Human-review status:** pending
- **STRIDE:** Unmapped — No reliable STRIDE category can be assigned from the available finding evidence.
- **Potential impact:** The impact cannot be determined from the available evidence and requires human review.
- **Recommended remediation:** Have a reviewer inspect the source context and determine a weakness-specific remediation before release.

**Evidence and explanation:**

The finding is in test-only code; confirm it is not shipped in production.
Severity rationale: Context indicates the reported pattern is likely safe, so impact is rated low pending human confirmation.
Confidence rationale: The contextual evidence supports a likely false-positive verdict, not a confirmed vulnerability.

**Code context reviewed:**

```
def test_only_python_and_requirements_are_kept():
    assert parse_diff(IRRELEVANT) == {"requirements.txt": [(2, 2)]}


def test_content_lines_that_look_like_headers_are_not_misparsed():
    assert parse_diff(TRICKY_CONTENT) == {"t.py": [(1, 1)]}


def test_overlaps():
    assert overlaps([(10, 12)], 12, 15)
    assert overlaps([(10, 12)], 8, 10)
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-033 — assert used · `tests/test_agent_diff.py:110` · B101</summary>

- **File and lines:** `tests/test_agent_diff.py:110`
- **Rule / CWE:** B101 / CWE-703
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
- **Human-review status:** pending
- **STRIDE:** Unmapped — No reliable STRIDE category can be assigned from the available finding evidence.
- **Potential impact:** The impact cannot be determined from the available evidence and requires human review.
- **Recommended remediation:** Have a reviewer inspect the source context and determine a weakness-specific remediation before release.

**Evidence and explanation:**

The finding is in test-only code; confirm it is not shipped in production.
Severity rationale: Context indicates the reported pattern is likely safe, so impact is rated low pending human confirmation.
Confidence rationale: The contextual evidence supports a likely false-positive verdict, not a confirmed vulnerability.

**Code context reviewed:**

```
def test_content_lines_that_look_like_headers_are_not_misparsed():
    assert parse_diff(TRICKY_CONTENT) == {"t.py": [(1, 1)]}


def test_overlaps():
    assert overlaps([(10, 12)], 12, 15)
    assert overlaps([(10, 12)], 8, 10)
    assert not overlaps([(10, 12)], 13, 20)
    assert not overlaps([], 1, 1)


```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-034 — assert used · `tests/test_agent_diff.py:111` · B101</summary>

- **File and lines:** `tests/test_agent_diff.py:111`
- **Rule / CWE:** B101 / CWE-703
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
- **Human-review status:** pending
- **STRIDE:** Unmapped — No reliable STRIDE category can be assigned from the available finding evidence.
- **Potential impact:** The impact cannot be determined from the available evidence and requires human review.
- **Recommended remediation:** Have a reviewer inspect the source context and determine a weakness-specific remediation before release.

**Evidence and explanation:**

The finding is in test-only code; confirm it is not shipped in production.
Severity rationale: Context indicates the reported pattern is likely safe, so impact is rated low pending human confirmation.
Confidence rationale: The contextual evidence supports a likely false-positive verdict, not a confirmed vulnerability.

**Code context reviewed:**

```
    assert parse_diff(TRICKY_CONTENT) == {"t.py": [(1, 1)]}


def test_overlaps():
    assert overlaps([(10, 12)], 12, 15)
    assert overlaps([(10, 12)], 8, 10)
    assert not overlaps([(10, 12)], 13, 20)
    assert not overlaps([], 1, 1)


def _git(repo, *args):
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-035 — assert used · `tests/test_agent_diff.py:112` · B101</summary>

- **File and lines:** `tests/test_agent_diff.py:112`
- **Rule / CWE:** B101 / CWE-703
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
- **Human-review status:** pending
- **STRIDE:** Unmapped — No reliable STRIDE category can be assigned from the available finding evidence.
- **Potential impact:** The impact cannot be determined from the available evidence and requires human review.
- **Recommended remediation:** Have a reviewer inspect the source context and determine a weakness-specific remediation before release.

**Evidence and explanation:**

The finding is in test-only code; confirm it is not shipped in production.
Severity rationale: Context indicates the reported pattern is likely safe, so impact is rated low pending human confirmation.
Confidence rationale: The contextual evidence supports a likely false-positive verdict, not a confirmed vulnerability.

**Code context reviewed:**

```


def test_overlaps():
    assert overlaps([(10, 12)], 12, 15)
    assert overlaps([(10, 12)], 8, 10)
    assert not overlaps([(10, 12)], 13, 20)
    assert not overlaps([], 1, 1)


def _git(repo, *args):
    subprocess.run(
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-036 — assert used · `tests/test_agent_diff.py:113` · B101</summary>

- **File and lines:** `tests/test_agent_diff.py:113`
- **Rule / CWE:** B101 / CWE-703
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
- **Human-review status:** pending
- **STRIDE:** Unmapped — No reliable STRIDE category can be assigned from the available finding evidence.
- **Potential impact:** The impact cannot be determined from the available evidence and requires human review.
- **Recommended remediation:** Have a reviewer inspect the source context and determine a weakness-specific remediation before release.

**Evidence and explanation:**

The finding is in test-only code; confirm it is not shipped in production.
Severity rationale: Context indicates the reported pattern is likely safe, so impact is rated low pending human confirmation.
Confidence rationale: The contextual evidence supports a likely false-positive verdict, not a confirmed vulnerability.

**Code context reviewed:**

```

def test_overlaps():
    assert overlaps([(10, 12)], 12, 15)
    assert overlaps([(10, 12)], 8, 10)
    assert not overlaps([(10, 12)], 13, 20)
    assert not overlaps([], 1, 1)


def _git(repo, *args):
    subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@t", *args],
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-039 — assert used · `tests/test_agent_diff.py:140` · B101</summary>

- **File and lines:** `tests/test_agent_diff.py:140`
- **Rule / CWE:** B101 / CWE-703
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
- **Human-review status:** pending
- **STRIDE:** Unmapped — No reliable STRIDE category can be assigned from the available finding evidence.
- **Potential impact:** The impact cannot be determined from the available evidence and requires human review.
- **Recommended remediation:** Have a reviewer inspect the source context and determine a weakness-specific remediation before release.

**Evidence and explanation:**

The finding is in test-only code; confirm it is not shipped in production.
Severity rationale: Context indicates the reported pattern is likely safe, so impact is rated low pending human confirmation.
Confidence rationale: The contextual evidence supports a likely false-positive verdict, not a confirmed vulnerability.

**Code context reviewed:**

```
    _git(tmp_path, "mv", "moved.py", "renamed.py")
    _git(tmp_path, "add", "-A")
    _git(tmp_path, "commit", "-qm", "change")

    changed = get_changed_lines(base, "HEAD", str(tmp_path))
    assert changed == {"added.py": [(1, 2)], "keep.py": [(2, 2)]}


def test_bad_ref_raises_diff_error(tmp_path):
    _git(tmp_path, "init", "-q")
    with pytest.raises(DiffError):
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

</details>

<details>
<summary><code>tests/test_agent_diff.py</code> · B607 · 2 finding(s) (SA-037, SA-038) · start process with partial path</summary>

<details>
<summary>SA-037 — start process with partial path · `tests/test_agent_diff.py:117-120` · B607</summary>

- **File and lines:** `tests/test_agent_diff.py:117-120`
- **Rule / CWE:** B607 / CWE-78
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
- **Human-review status:** pending
- **STRIDE:** Elevation of Privilege — OS command injection can execute attacker-selected commands with the application's privileges.
- **Potential impact:** An attacker may execute operating-system commands with the privileges of the application process.
- **Recommended remediation:** Avoid shell=True; pass a fixed executable and argument list, validate arguments, and apply least privilege.

**Evidence and explanation:**

The finding is in test-only code; confirm it is not shipped in production.
Severity rationale: Context indicates the reported pattern is likely safe, so impact is rated low pending human confirmation.
Confidence rationale: The contextual evidence supports a likely false-positive verdict, not a confirmed vulnerability.

**Code context reviewed:**

```
    assert not overlaps([(10, 12)], 13, 20)
    assert not overlaps([], 1, 1)


def _git(repo, *args):
    subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@t", *args],
        cwd=repo, check=True, capture_output=True, text=True,
    )


```

**Scanner explanation:** Starting a process with a partial executable path Also reported by: bandit B603.

</details>

<details>
<summary>SA-038 — start process with partial path · `tests/test_agent_diff.py:130` · B607</summary>

- **File and lines:** `tests/test_agent_diff.py:130`
- **Rule / CWE:** B607 / CWE-78
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
- **Human-review status:** pending
- **STRIDE:** Elevation of Privilege — OS command injection can execute attacker-selected commands with the application's privileges.
- **Potential impact:** An attacker may execute operating-system commands with the privileges of the application process.
- **Recommended remediation:** Avoid shell=True; pass a fixed executable and argument list, validate arguments, and apply least privilege.

**Evidence and explanation:**

The finding is in test-only code; confirm it is not shipped in production.
Severity rationale: Context indicates the reported pattern is likely safe, so impact is rated low pending human confirmation.
Confidence rationale: The contextual evidence supports a likely false-positive verdict, not a confirmed vulnerability.

**Code context reviewed:**

```
    (tmp_path / "keep.py").write_text("a = 1\nb = 2\nc = 3\n")
    (tmp_path / "gone.py").write_text("x = 1\n")
    (tmp_path / "moved.py").write_text("\n".join(f"l{i} = {i}" for i in range(20)) + "\n")
    _git(tmp_path, "add", "-A")
    _git(tmp_path, "commit", "-qm", "base")
    base = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=tmp_path, text=True).strip()

    (tmp_path / "keep.py").write_text("a = 1\nb = 99\nc = 3\n")
    (tmp_path / "added.py").write_text("n = 1\nm = 2\n")
    (tmp_path / "gone.py").unlink()
    _git(tmp_path, "mv", "moved.py", "renamed.py")
```

**Scanner explanation:** Starting a process with a partial executable path Also reported by: bandit B603.

</details>

</details>

<details>
<summary><code>tests/test_agent_models.py</code> · B101 · 6 finding(s) (SA-040, SA-041, SA-042, SA-043, SA-044, SA-045) · assert used</summary>

<details>
<summary>SA-040 — assert used · `tests/test_agent_models.py:14` · B101</summary>

- **File and lines:** `tests/test_agent_models.py:14`
- **Rule / CWE:** B101 / CWE-703
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
- **Human-review status:** pending
- **STRIDE:** Unmapped — No reliable STRIDE category can be assigned from the available finding evidence.
- **Potential impact:** The impact cannot be determined from the available evidence and requires human review.
- **Recommended remediation:** Have a reviewer inspect the source context and determine a weakness-specific remediation before release.

**Evidence and explanation:**

The finding is in test-only code; confirm it is not shipped in production.
Severity rationale: Context indicates the reported pattern is likely safe, so impact is rated low pending human confirmation.
Confidence rationale: The contextual evidence supports a likely false-positive verdict, not a confirmed vulnerability.

**Code context reviewed:**

```
                  "stride", "status"]


def test_finding_has_the_17_contract_fields_in_order():
    f = Finding(id="SA-001", tool="bandit", rule_id="B101", title="t", file="a.py", line_start=1, line_end=1)
    assert list(f.to_dict()) == FINDING_FIELDS


def test_sample_json_matches_the_contract():
    data = json.loads(SAMPLE.read_text(encoding="utf-8"))
    assert {"findings", "scanner_statuses", "not_scanned"} <= set(data)
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-041 — assert used · `tests/test_agent_models.py:19` · B101</summary>

- **File and lines:** `tests/test_agent_models.py:19`
- **Rule / CWE:** B101 / CWE-703
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
- **Human-review status:** pending
- **STRIDE:** Unmapped — No reliable STRIDE category can be assigned from the available finding evidence.
- **Potential impact:** The impact cannot be determined from the available evidence and requires human review.
- **Recommended remediation:** Have a reviewer inspect the source context and determine a weakness-specific remediation before release.

**Evidence and explanation:**

The finding is in test-only code; confirm it is not shipped in production.
Severity rationale: Context indicates the reported pattern is likely safe, so impact is rated low pending human confirmation.
Confidence rationale: The contextual evidence supports a likely false-positive verdict, not a confirmed vulnerability.

**Code context reviewed:**

```
    assert list(f.to_dict()) == FINDING_FIELDS


def test_sample_json_matches_the_contract():
    data = json.loads(SAMPLE.read_text(encoding="utf-8"))
    assert {"findings", "scanner_statuses", "not_scanned"} <= set(data)
    for item in data["findings"]:
        assert list(item) == FINDING_FIELDS
        assert Finding.from_dict(item).to_dict() == item
    for s in data["scanner_statuses"]:
        assert ScannerStatus.from_dict(s).to_dict() == s
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-042 — assert used · `tests/test_agent_models.py:21` · B101</summary>

- **File and lines:** `tests/test_agent_models.py:21`
- **Rule / CWE:** B101 / CWE-703
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
- **Human-review status:** pending
- **STRIDE:** Unmapped — No reliable STRIDE category can be assigned from the available finding evidence.
- **Potential impact:** The impact cannot be determined from the available evidence and requires human review.
- **Recommended remediation:** Have a reviewer inspect the source context and determine a weakness-specific remediation before release.

**Evidence and explanation:**

The finding is in test-only code; confirm it is not shipped in production.
Severity rationale: Context indicates the reported pattern is likely safe, so impact is rated low pending human confirmation.
Confidence rationale: The contextual evidence supports a likely false-positive verdict, not a confirmed vulnerability.

**Code context reviewed:**

```

def test_sample_json_matches_the_contract():
    data = json.loads(SAMPLE.read_text(encoding="utf-8"))
    assert {"findings", "scanner_statuses", "not_scanned"} <= set(data)
    for item in data["findings"]:
        assert list(item) == FINDING_FIELDS
        assert Finding.from_dict(item).to_dict() == item
    for s in data["scanner_statuses"]:
        assert ScannerStatus.from_dict(s).to_dict() == s
        assert s["status"] in ("ok", "failed", "unavailable")
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-043 — assert used · `tests/test_agent_models.py:22` · B101</summary>

- **File and lines:** `tests/test_agent_models.py:22`
- **Rule / CWE:** B101 / CWE-703
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
- **Human-review status:** pending
- **STRIDE:** Unmapped — No reliable STRIDE category can be assigned from the available finding evidence.
- **Potential impact:** The impact cannot be determined from the available evidence and requires human review.
- **Recommended remediation:** Have a reviewer inspect the source context and determine a weakness-specific remediation before release.

**Evidence and explanation:**

The finding is in test-only code; confirm it is not shipped in production.
Severity rationale: Context indicates the reported pattern is likely safe, so impact is rated low pending human confirmation.
Confidence rationale: The contextual evidence supports a likely false-positive verdict, not a confirmed vulnerability.

**Code context reviewed:**

```
def test_sample_json_matches_the_contract():
    data = json.loads(SAMPLE.read_text(encoding="utf-8"))
    assert {"findings", "scanner_statuses", "not_scanned"} <= set(data)
    for item in data["findings"]:
        assert list(item) == FINDING_FIELDS
        assert Finding.from_dict(item).to_dict() == item
    for s in data["scanner_statuses"]:
        assert ScannerStatus.from_dict(s).to_dict() == s
        assert s["status"] in ("ok", "failed", "unavailable")
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-044 — assert used · `tests/test_agent_models.py:24` · B101</summary>

- **File and lines:** `tests/test_agent_models.py:24`
- **Rule / CWE:** B101 / CWE-703
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
- **Human-review status:** pending
- **STRIDE:** Unmapped — No reliable STRIDE category can be assigned from the available finding evidence.
- **Potential impact:** The impact cannot be determined from the available evidence and requires human review.
- **Recommended remediation:** Have a reviewer inspect the source context and determine a weakness-specific remediation before release.

**Evidence and explanation:**

The finding is in test-only code; confirm it is not shipped in production.
Severity rationale: Context indicates the reported pattern is likely safe, so impact is rated low pending human confirmation.
Confidence rationale: The contextual evidence supports a likely false-positive verdict, not a confirmed vulnerability.

**Code context reviewed:**

```
    assert {"findings", "scanner_statuses", "not_scanned"} <= set(data)
    for item in data["findings"]:
        assert list(item) == FINDING_FIELDS
        assert Finding.from_dict(item).to_dict() == item
    for s in data["scanner_statuses"]:
        assert ScannerStatus.from_dict(s).to_dict() == s
        assert s["status"] in ("ok", "failed", "unavailable")
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-045 — assert used · `tests/test_agent_models.py:25` · B101</summary>

- **File and lines:** `tests/test_agent_models.py:25`
- **Rule / CWE:** B101 / CWE-703
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
- **Human-review status:** pending
- **STRIDE:** Unmapped — No reliable STRIDE category can be assigned from the available finding evidence.
- **Potential impact:** The impact cannot be determined from the available evidence and requires human review.
- **Recommended remediation:** Have a reviewer inspect the source context and determine a weakness-specific remediation before release.

**Evidence and explanation:**

The finding is in test-only code; confirm it is not shipped in production.
Severity rationale: Context indicates the reported pattern is likely safe, so impact is rated low pending human confirmation.
Confidence rationale: The contextual evidence supports a likely false-positive verdict, not a confirmed vulnerability.

**Code context reviewed:**

```
    for item in data["findings"]:
        assert list(item) == FINDING_FIELDS
        assert Finding.from_dict(item).to_dict() == item
    for s in data["scanner_statuses"]:
        assert ScannerStatus.from_dict(s).to_dict() == s
        assert s["status"] in ("ok", "failed", "unavailable")
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

</details>

<details>
<summary><code>tests/test_agent_normalize.py</code> · B101 · 15 finding(s) (SA-046, SA-047, SA-048, SA-049, SA-050, SA-051, SA-052, SA-053, SA-054, SA-055, SA-056, SA-057, SA-058, SA-059, SA-060) · assert used</summary>

<details>
<summary>SA-046 — assert used · `tests/test_agent_normalize.py:28` · B101</summary>

- **File and lines:** `tests/test_agent_normalize.py:28`
- **Rule / CWE:** B101 / CWE-703
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
- **Human-review status:** pending
- **STRIDE:** Unmapped — No reliable STRIDE category can be assigned from the available finding evidence.
- **Potential impact:** The impact cannot be determined from the available evidence and requires human review.
- **Recommended remediation:** Have a reviewer inspect the source context and determine a weakness-specific remediation before release.

**Evidence and explanation:**

The finding is in test-only code; confirm it is not shipped in production.
Severity rationale: Context indicates the reported pattern is likely safe, so impact is rated low pending human confirmation.
Confidence rationale: The contextual evidence supports a likely false-positive verdict, not a confirmed vulnerability.

**Code context reviewed:**

```
CHANGED = {"app.py": [(5, 8)], "requirements.txt": [(2, 2)]}


def test_bandit_keeps_only_changed_lines_and_maps_fields():
    findings = normalize_bandit(BANDIT_RESULTS, CHANGED)
    assert len(findings) == 1
    f = findings[0]
    assert (f.tool, f.rule_id, f.file, f.line_start, f.line_end) == ("bandit", "B602", "app.py", 6, 6)
    assert (f.severity, f.confidence, f.cwe) == ("high", "high", "CWE-78")
    assert f.snippet.endswith("subprocess.call(cmd, shell=True)")
    assert f.sources == ["bandit"]
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-047 — assert used · `tests/test_agent_normalize.py:30` · B101</summary>

- **File and lines:** `tests/test_agent_normalize.py:30`
- **Rule / CWE:** B101 / CWE-703
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
- **Human-review status:** pending
- **STRIDE:** Unmapped — No reliable STRIDE category can be assigned from the available finding evidence.
- **Potential impact:** The impact cannot be determined from the available evidence and requires human review.
- **Recommended remediation:** Have a reviewer inspect the source context and determine a weakness-specific remediation before release.

**Evidence and explanation:**

The finding is in test-only code; confirm it is not shipped in production.
Severity rationale: Context indicates the reported pattern is likely safe, so impact is rated low pending human confirmation.
Confidence rationale: The contextual evidence supports a likely false-positive verdict, not a confirmed vulnerability.

**Code context reviewed:**

```

def test_bandit_keeps_only_changed_lines_and_maps_fields():
    findings = normalize_bandit(BANDIT_RESULTS, CHANGED)
    assert len(findings) == 1
    f = findings[0]
    assert (f.tool, f.rule_id, f.file, f.line_start, f.line_end) == ("bandit", "B602", "app.py", 6, 6)
    assert (f.severity, f.confidence, f.cwe) == ("high", "high", "CWE-78")
    assert f.snippet.endswith("subprocess.call(cmd, shell=True)")
    assert f.sources == ["bandit"]
    assert (f.verdict, f.status, f.evidence, f.stride) == ("unvalidated", "pending", "", "")

```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-048 — assert used · `tests/test_agent_normalize.py:31` · B101</summary>

- **File and lines:** `tests/test_agent_normalize.py:31`
- **Rule / CWE:** B101 / CWE-703
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
- **Human-review status:** pending
- **STRIDE:** Unmapped — No reliable STRIDE category can be assigned from the available finding evidence.
- **Potential impact:** The impact cannot be determined from the available evidence and requires human review.
- **Recommended remediation:** Have a reviewer inspect the source context and determine a weakness-specific remediation before release.

**Evidence and explanation:**

The finding is in test-only code; confirm it is not shipped in production.
Severity rationale: Context indicates the reported pattern is likely safe, so impact is rated low pending human confirmation.
Confidence rationale: The contextual evidence supports a likely false-positive verdict, not a confirmed vulnerability.

**Code context reviewed:**

```
def test_bandit_keeps_only_changed_lines_and_maps_fields():
    findings = normalize_bandit(BANDIT_RESULTS, CHANGED)
    assert len(findings) == 1
    f = findings[0]
    assert (f.tool, f.rule_id, f.file, f.line_start, f.line_end) == ("bandit", "B602", "app.py", 6, 6)
    assert (f.severity, f.confidence, f.cwe) == ("high", "high", "CWE-78")
    assert f.snippet.endswith("subprocess.call(cmd, shell=True)")
    assert f.sources == ["bandit"]
    assert (f.verdict, f.status, f.evidence, f.stride) == ("unvalidated", "pending", "", "")


```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-049 — assert used · `tests/test_agent_normalize.py:32` · B101</summary>

- **File and lines:** `tests/test_agent_normalize.py:32`
- **Rule / CWE:** B101 / CWE-703
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
- **Human-review status:** pending
- **STRIDE:** Unmapped — No reliable STRIDE category can be assigned from the available finding evidence.
- **Potential impact:** The impact cannot be determined from the available evidence and requires human review.
- **Recommended remediation:** Have a reviewer inspect the source context and determine a weakness-specific remediation before release.

**Evidence and explanation:**

The finding is in test-only code; confirm it is not shipped in production.
Severity rationale: Context indicates the reported pattern is likely safe, so impact is rated low pending human confirmation.
Confidence rationale: The contextual evidence supports a likely false-positive verdict, not a confirmed vulnerability.

**Code context reviewed:**

```
    findings = normalize_bandit(BANDIT_RESULTS, CHANGED)
    assert len(findings) == 1
    f = findings[0]
    assert (f.tool, f.rule_id, f.file, f.line_start, f.line_end) == ("bandit", "B602", "app.py", 6, 6)
    assert (f.severity, f.confidence, f.cwe) == ("high", "high", "CWE-78")
    assert f.snippet.endswith("subprocess.call(cmd, shell=True)")
    assert f.sources == ["bandit"]
    assert (f.verdict, f.status, f.evidence, f.stride) == ("unvalidated", "pending", "", "")


def test_bandit_windows_and_absolute_paths_are_normalised(tmp_path):
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-050 — assert used · `tests/test_agent_normalize.py:33` · B101</summary>

- **File and lines:** `tests/test_agent_normalize.py:33`
- **Rule / CWE:** B101 / CWE-703
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
- **Human-review status:** pending
- **STRIDE:** Unmapped — No reliable STRIDE category can be assigned from the available finding evidence.
- **Potential impact:** The impact cannot be determined from the available evidence and requires human review.
- **Recommended remediation:** Have a reviewer inspect the source context and determine a weakness-specific remediation before release.

**Evidence and explanation:**

The finding is in test-only code; confirm it is not shipped in production.
Severity rationale: Context indicates the reported pattern is likely safe, so impact is rated low pending human confirmation.
Confidence rationale: The contextual evidence supports a likely false-positive verdict, not a confirmed vulnerability.

**Code context reviewed:**

```
    assert len(findings) == 1
    f = findings[0]
    assert (f.tool, f.rule_id, f.file, f.line_start, f.line_end) == ("bandit", "B602", "app.py", 6, 6)
    assert (f.severity, f.confidence, f.cwe) == ("high", "high", "CWE-78")
    assert f.snippet.endswith("subprocess.call(cmd, shell=True)")
    assert f.sources == ["bandit"]
    assert (f.verdict, f.status, f.evidence, f.stride) == ("unvalidated", "pending", "", "")


def test_bandit_windows_and_absolute_paths_are_normalised(tmp_path):
    item = dict(BANDIT_RESULTS[0], filename=str(tmp_path / "app.py"))
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-051 — assert used · `tests/test_agent_normalize.py:34` · B101</summary>

- **File and lines:** `tests/test_agent_normalize.py:34`
- **Rule / CWE:** B101 / CWE-703
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
- **Human-review status:** pending
- **STRIDE:** Unmapped — No reliable STRIDE category can be assigned from the available finding evidence.
- **Potential impact:** The impact cannot be determined from the available evidence and requires human review.
- **Recommended remediation:** Have a reviewer inspect the source context and determine a weakness-specific remediation before release.

**Evidence and explanation:**

The finding is in test-only code; confirm it is not shipped in production.
Severity rationale: Context indicates the reported pattern is likely safe, so impact is rated low pending human confirmation.
Confidence rationale: The contextual evidence supports a likely false-positive verdict, not a confirmed vulnerability.

**Code context reviewed:**

```
    f = findings[0]
    assert (f.tool, f.rule_id, f.file, f.line_start, f.line_end) == ("bandit", "B602", "app.py", 6, 6)
    assert (f.severity, f.confidence, f.cwe) == ("high", "high", "CWE-78")
    assert f.snippet.endswith("subprocess.call(cmd, shell=True)")
    assert f.sources == ["bandit"]
    assert (f.verdict, f.status, f.evidence, f.stride) == ("unvalidated", "pending", "", "")


def test_bandit_windows_and_absolute_paths_are_normalised(tmp_path):
    item = dict(BANDIT_RESULTS[0], filename=str(tmp_path / "app.py"))
    assert normalize_bandit([item], CHANGED, repo_dir=str(tmp_path))[0].file == "app.py"
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-052 — assert used · `tests/test_agent_normalize.py:39` · B101</summary>

- **File and lines:** `tests/test_agent_normalize.py:39`
- **Rule / CWE:** B101 / CWE-703
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
- **Human-review status:** pending
- **STRIDE:** Unmapped — No reliable STRIDE category can be assigned from the available finding evidence.
- **Potential impact:** The impact cannot be determined from the available evidence and requires human review.
- **Recommended remediation:** Have a reviewer inspect the source context and determine a weakness-specific remediation before release.

**Evidence and explanation:**

The finding is in test-only code; confirm it is not shipped in production.
Severity rationale: Context indicates the reported pattern is likely safe, so impact is rated low pending human confirmation.
Confidence rationale: The contextual evidence supports a likely false-positive verdict, not a confirmed vulnerability.

**Code context reviewed:**

```
    assert (f.verdict, f.status, f.evidence, f.stride) == ("unvalidated", "pending", "", "")


def test_bandit_windows_and_absolute_paths_are_normalised(tmp_path):
    item = dict(BANDIT_RESULTS[0], filename=str(tmp_path / "app.py"))
    assert normalize_bandit([item], CHANGED, repo_dir=str(tmp_path))[0].file == "app.py"
    item = dict(BANDIT_RESULTS[0], filename=".\\app.py")
    assert normalize_bandit([item], CHANGED)[0].file == "app.py"


REQ_LINES = ["Flask==2.0.1", "# comment", "Werkzeug==3.1.3", "pytest==8.3.4"]
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-053 — assert used · `tests/test_agent_normalize.py:41` · B101</summary>

- **File and lines:** `tests/test_agent_normalize.py:41`
- **Rule / CWE:** B101 / CWE-703
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
- **Human-review status:** pending
- **STRIDE:** Unmapped — No reliable STRIDE category can be assigned from the available finding evidence.
- **Potential impact:** The impact cannot be determined from the available evidence and requires human review.
- **Recommended remediation:** Have a reviewer inspect the source context and determine a weakness-specific remediation before release.

**Evidence and explanation:**

The finding is in test-only code; confirm it is not shipped in production.
Severity rationale: Context indicates the reported pattern is likely safe, so impact is rated low pending human confirmation.
Confidence rationale: The contextual evidence supports a likely false-positive verdict, not a confirmed vulnerability.

**Code context reviewed:**

```

def test_bandit_windows_and_absolute_paths_are_normalised(tmp_path):
    item = dict(BANDIT_RESULTS[0], filename=str(tmp_path / "app.py"))
    assert normalize_bandit([item], CHANGED, repo_dir=str(tmp_path))[0].file == "app.py"
    item = dict(BANDIT_RESULTS[0], filename=".\\app.py")
    assert normalize_bandit([item], CHANGED)[0].file == "app.py"


REQ_LINES = ["Flask==2.0.1", "# comment", "Werkzeug==3.1.3", "pytest==8.3.4"]
DEPS = [
    {"name": "flask", "version": "2.0.1", "vulns": [
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-054 — assert used · `tests/test_agent_normalize.py:57` · B101</summary>

- **File and lines:** `tests/test_agent_normalize.py:57`
- **Rule / CWE:** B101 / CWE-703
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
- **Human-review status:** pending
- **STRIDE:** Unmapped — No reliable STRIDE category can be assigned from the available finding evidence.
- **Potential impact:** The impact cannot be determined from the available evidence and requires human review.
- **Recommended remediation:** Have a reviewer inspect the source context and determine a weakness-specific remediation before release.

**Evidence and explanation:**

The finding is in test-only code; confirm it is not shipped in production.
Severity rationale: Context indicates the reported pattern is likely safe, so impact is rated low pending human confirmation.
Confidence rationale: The contextual evidence supports a likely false-positive verdict, not a confirmed vulnerability.

**Code context reviewed:**

```
]


def test_pip_audit_links_to_changed_requirements_line_only():
    findings = normalize_pip_audit(DEPS, {"requirements.txt": [(1, 1)]}, REQ_LINES)
    assert len(findings) == 1  # Werkzeug is line 3 (unchanged), click is transitive
    f = findings[0]
    assert (f.file, f.line_start, f.line_end) == ("requirements.txt", 1, 1)
    assert f.rule_id == "PYSEC-2023-62" and f.cwe == "CWE-1395"
    assert f.snippet == "Flask==2.0.1" and f.sources == ["pip-audit"]
    assert "CVE-2023-30861" in f.message and "2.2.5" in f.message
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-055 — assert used · `tests/test_agent_normalize.py:59` · B101</summary>

- **File and lines:** `tests/test_agent_normalize.py:59`
- **Rule / CWE:** B101 / CWE-703
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
- **Human-review status:** pending
- **STRIDE:** Unmapped — No reliable STRIDE category can be assigned from the available finding evidence.
- **Potential impact:** The impact cannot be determined from the available evidence and requires human review.
- **Recommended remediation:** Have a reviewer inspect the source context and determine a weakness-specific remediation before release.

**Evidence and explanation:**

The finding is in test-only code; confirm it is not shipped in production.
Severity rationale: Context indicates the reported pattern is likely safe, so impact is rated low pending human confirmation.
Confidence rationale: The contextual evidence supports a likely false-positive verdict, not a confirmed vulnerability.

**Code context reviewed:**

```

def test_pip_audit_links_to_changed_requirements_line_only():
    findings = normalize_pip_audit(DEPS, {"requirements.txt": [(1, 1)]}, REQ_LINES)
    assert len(findings) == 1  # Werkzeug is line 3 (unchanged), click is transitive
    f = findings[0]
    assert (f.file, f.line_start, f.line_end) == ("requirements.txt", 1, 1)
    assert f.rule_id == "PYSEC-2023-62" and f.cwe == "CWE-1395"
    assert f.snippet == "Flask==2.0.1" and f.sources == ["pip-audit"]
    assert "CVE-2023-30861" in f.message and "2.2.5" in f.message
    assert "\n" not in f.message

```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-056 — assert used · `tests/test_agent_normalize.py:60` · B101</summary>

- **File and lines:** `tests/test_agent_normalize.py:60`
- **Rule / CWE:** B101 / CWE-703
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
- **Human-review status:** pending
- **STRIDE:** Unmapped — No reliable STRIDE category can be assigned from the available finding evidence.
- **Potential impact:** The impact cannot be determined from the available evidence and requires human review.
- **Recommended remediation:** Have a reviewer inspect the source context and determine a weakness-specific remediation before release.

**Evidence and explanation:**

The finding is in test-only code; confirm it is not shipped in production.
Severity rationale: Context indicates the reported pattern is likely safe, so impact is rated low pending human confirmation.
Confidence rationale: The contextual evidence supports a likely false-positive verdict, not a confirmed vulnerability.

**Code context reviewed:**

```
def test_pip_audit_links_to_changed_requirements_line_only():
    findings = normalize_pip_audit(DEPS, {"requirements.txt": [(1, 1)]}, REQ_LINES)
    assert len(findings) == 1  # Werkzeug is line 3 (unchanged), click is transitive
    f = findings[0]
    assert (f.file, f.line_start, f.line_end) == ("requirements.txt", 1, 1)
    assert f.rule_id == "PYSEC-2023-62" and f.cwe == "CWE-1395"
    assert f.snippet == "Flask==2.0.1" and f.sources == ["pip-audit"]
    assert "CVE-2023-30861" in f.message and "2.2.5" in f.message
    assert "\n" not in f.message


```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-057 — assert used · `tests/test_agent_normalize.py:61` · B101</summary>

- **File and lines:** `tests/test_agent_normalize.py:61`
- **Rule / CWE:** B101 / CWE-703
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
- **Human-review status:** pending
- **STRIDE:** Unmapped — No reliable STRIDE category can be assigned from the available finding evidence.
- **Potential impact:** The impact cannot be determined from the available evidence and requires human review.
- **Recommended remediation:** Have a reviewer inspect the source context and determine a weakness-specific remediation before release.

**Evidence and explanation:**

The finding is in test-only code; confirm it is not shipped in production.
Severity rationale: Context indicates the reported pattern is likely safe, so impact is rated low pending human confirmation.
Confidence rationale: The contextual evidence supports a likely false-positive verdict, not a confirmed vulnerability.

**Code context reviewed:**

```
    findings = normalize_pip_audit(DEPS, {"requirements.txt": [(1, 1)]}, REQ_LINES)
    assert len(findings) == 1  # Werkzeug is line 3 (unchanged), click is transitive
    f = findings[0]
    assert (f.file, f.line_start, f.line_end) == ("requirements.txt", 1, 1)
    assert f.rule_id == "PYSEC-2023-62" and f.cwe == "CWE-1395"
    assert f.snippet == "Flask==2.0.1" and f.sources == ["pip-audit"]
    assert "CVE-2023-30861" in f.message and "2.2.5" in f.message
    assert "\n" not in f.message


def test_pip_audit_nothing_changed_means_no_findings():
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-058 — assert used · `tests/test_agent_normalize.py:62` · B101</summary>

- **File and lines:** `tests/test_agent_normalize.py:62`
- **Rule / CWE:** B101 / CWE-703
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
- **Human-review status:** pending
- **STRIDE:** Unmapped — No reliable STRIDE category can be assigned from the available finding evidence.
- **Potential impact:** The impact cannot be determined from the available evidence and requires human review.
- **Recommended remediation:** Have a reviewer inspect the source context and determine a weakness-specific remediation before release.

**Evidence and explanation:**

The finding is in test-only code; confirm it is not shipped in production.
Severity rationale: Context indicates the reported pattern is likely safe, so impact is rated low pending human confirmation.
Confidence rationale: The contextual evidence supports a likely false-positive verdict, not a confirmed vulnerability.

**Code context reviewed:**

```
    assert len(findings) == 1  # Werkzeug is line 3 (unchanged), click is transitive
    f = findings[0]
    assert (f.file, f.line_start, f.line_end) == ("requirements.txt", 1, 1)
    assert f.rule_id == "PYSEC-2023-62" and f.cwe == "CWE-1395"
    assert f.snippet == "Flask==2.0.1" and f.sources == ["pip-audit"]
    assert "CVE-2023-30861" in f.message and "2.2.5" in f.message
    assert "\n" not in f.message


def test_pip_audit_nothing_changed_means_no_findings():
    assert normalize_pip_audit(DEPS, {}, REQ_LINES) == []
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-059 — assert used · `tests/test_agent_normalize.py:63` · B101</summary>

- **File and lines:** `tests/test_agent_normalize.py:63`
- **Rule / CWE:** B101 / CWE-703
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
- **Human-review status:** pending
- **STRIDE:** Unmapped — No reliable STRIDE category can be assigned from the available finding evidence.
- **Potential impact:** The impact cannot be determined from the available evidence and requires human review.
- **Recommended remediation:** Have a reviewer inspect the source context and determine a weakness-specific remediation before release.

**Evidence and explanation:**

The finding is in test-only code; confirm it is not shipped in production.
Severity rationale: Context indicates the reported pattern is likely safe, so impact is rated low pending human confirmation.
Confidence rationale: The contextual evidence supports a likely false-positive verdict, not a confirmed vulnerability.

**Code context reviewed:**

```
    f = findings[0]
    assert (f.file, f.line_start, f.line_end) == ("requirements.txt", 1, 1)
    assert f.rule_id == "PYSEC-2023-62" and f.cwe == "CWE-1395"
    assert f.snippet == "Flask==2.0.1" and f.sources == ["pip-audit"]
    assert "CVE-2023-30861" in f.message and "2.2.5" in f.message
    assert "\n" not in f.message


def test_pip_audit_nothing_changed_means_no_findings():
    assert normalize_pip_audit(DEPS, {}, REQ_LINES) == []
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-060 — assert used · `tests/test_agent_normalize.py:67` · B101</summary>

- **File and lines:** `tests/test_agent_normalize.py:67`
- **Rule / CWE:** B101 / CWE-703
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
- **Human-review status:** pending
- **STRIDE:** Unmapped — No reliable STRIDE category can be assigned from the available finding evidence.
- **Potential impact:** The impact cannot be determined from the available evidence and requires human review.
- **Recommended remediation:** Have a reviewer inspect the source context and determine a weakness-specific remediation before release.

**Evidence and explanation:**

The finding is in test-only code; confirm it is not shipped in production.
Severity rationale: Context indicates the reported pattern is likely safe, so impact is rated low pending human confirmation.
Confidence rationale: The contextual evidence supports a likely false-positive verdict, not a confirmed vulnerability.

**Code context reviewed:**

```
    assert "CVE-2023-30861" in f.message and "2.2.5" in f.message
    assert "\n" not in f.message


def test_pip_audit_nothing_changed_means_no_findings():
    assert normalize_pip_audit(DEPS, {}, REQ_LINES) == []
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

</details>

<details>
<summary><code>tests/test_agent_scanners.py</code> · B404 · 1 finding(s) (SA-061) · blacklist</summary>

<details>
<summary>SA-061 — blacklist · `tests/test_agent_scanners.py:2` · B404</summary>

- **File and lines:** `tests/test_agent_scanners.py:2`
- **Rule / CWE:** B404 / CWE-78
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
- **Human-review status:** pending
- **STRIDE:** Elevation of Privilege — OS command injection can execute attacker-selected commands with the application's privileges.
- **Potential impact:** An attacker may execute operating-system commands with the privileges of the application process.
- **Recommended remediation:** Avoid shell=True; pass a fixed executable and argument list, validate arguments, and apply least privilege.

**Evidence and explanation:**

The finding is in test-only code; confirm it is not shipped in production.
Severity rationale: Context indicates the reported pattern is likely safe, so impact is rated low pending human confirmation.
Confidence rationale: The contextual evidence supports a likely false-positive verdict, not a confirmed vulnerability.

**Code context reviewed:**

```
import json
import subprocess
from types import SimpleNamespace

import security_agent.scanners.bandit_scanner as bandit_mod
import security_agent.scanners.pip_audit_scanner as pip_mod
from security_agent.scanners import tool_command
```

**Scanner explanation:** Consider possible security implications associated with the subprocess module.

</details>

</details>

<details>
<summary><code>tests/test_agent_scanners.py</code> · B101 · 11 finding(s) (SA-062, SA-063, SA-064, SA-065, SA-066, SA-067, SA-068, SA-069, SA-070, SA-071, SA-072) · assert used</summary>

<details>
<summary>SA-062 — assert used · `tests/test_agent_scanners.py:25` · B101</summary>

- **File and lines:** `tests/test_agent_scanners.py:25`
- **Rule / CWE:** B101 / CWE-703
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
- **Human-review status:** pending
- **STRIDE:** Unmapped — No reliable STRIDE category can be assigned from the available finding evidence.
- **Potential impact:** The impact cannot be determined from the available evidence and requires human review.
- **Recommended remediation:** Have a reviewer inspect the source context and determine a weakness-specific remediation before release.

**Evidence and explanation:**

The finding is in test-only code; confirm it is not shipped in production.
Severity rationale: Context indicates the reported pattern is likely safe, so impact is rated low pending human confirmation.
Confidence rationale: The contextual evidence supports a likely false-positive verdict, not a confirmed vulnerability.

**Code context reviewed:**

```


def test_bandit_not_installed_is_unavailable_not_exception(monkeypatch):
    monkeypatch.setattr(bandit_mod, "tool_command", lambda *a: None)
    status, results = bandit_mod.run_bandit(["app.py"])
    assert status.status == "unavailable" and results == []


def test_bandit_crash_is_failed_not_exception(monkeypatch):
    installed(monkeypatch, bandit_mod)
    status, results = bandit_mod.run_bandit(
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-063 — assert used · `tests/test_agent_scanners.py:32` · B101</summary>

- **File and lines:** `tests/test_agent_scanners.py:32`
- **Rule / CWE:** B101 / CWE-703
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
- **Human-review status:** pending
- **STRIDE:** Unmapped — No reliable STRIDE category can be assigned from the available finding evidence.
- **Potential impact:** The impact cannot be determined from the available evidence and requires human review.
- **Recommended remediation:** Have a reviewer inspect the source context and determine a weakness-specific remediation before release.

**Evidence and explanation:**

The finding is in test-only code; confirm it is not shipped in production.
Severity rationale: Context indicates the reported pattern is likely safe, so impact is rated low pending human confirmation.
Confidence rationale: The contextual evidence supports a likely false-positive verdict, not a confirmed vulnerability.

**Code context reviewed:**

```

def test_bandit_crash_is_failed_not_exception(monkeypatch):
    installed(monkeypatch, bandit_mod)
    status, results = bandit_mod.run_bandit(
        ["app.py"], runner=fake_runner(stdout="Traceback...", stderr="boom", returncode=2))
    assert status.status == "failed" and results == []


def test_bandit_cannot_start_is_failed(monkeypatch):
    installed(monkeypatch, bandit_mod)
    status, _ = bandit_mod.run_bandit(["app.py"], runner=fake_runner(exc=FileNotFoundError("no bandit")))
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-064 — assert used · `tests/test_agent_scanners.py:38` · B101</summary>

- **File and lines:** `tests/test_agent_scanners.py:38`
- **Rule / CWE:** B101 / CWE-703
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
- **Human-review status:** pending
- **STRIDE:** Unmapped — No reliable STRIDE category can be assigned from the available finding evidence.
- **Potential impact:** The impact cannot be determined from the available evidence and requires human review.
- **Recommended remediation:** Have a reviewer inspect the source context and determine a weakness-specific remediation before release.

**Evidence and explanation:**

The finding is in test-only code; confirm it is not shipped in production.
Severity rationale: Context indicates the reported pattern is likely safe, so impact is rated low pending human confirmation.
Confidence rationale: The contextual evidence supports a likely false-positive verdict, not a confirmed vulnerability.

**Code context reviewed:**

```


def test_bandit_cannot_start_is_failed(monkeypatch):
    installed(monkeypatch, bandit_mod)
    status, _ = bandit_mod.run_bandit(["app.py"], runner=fake_runner(exc=FileNotFoundError("no bandit")))
    assert status.status == "failed" and "could not start" in status.message


def test_bandit_timeout_is_failed(monkeypatch):
    installed(monkeypatch, bandit_mod)
    exc = subprocess.TimeoutExpired(cmd="bandit", timeout=1)
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-065 — assert used · `tests/test_agent_scanners.py:45` · B101</summary>

- **File and lines:** `tests/test_agent_scanners.py:45`
- **Rule / CWE:** B101 / CWE-703
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
- **Human-review status:** pending
- **STRIDE:** Unmapped — No reliable STRIDE category can be assigned from the available finding evidence.
- **Potential impact:** The impact cannot be determined from the available evidence and requires human review.
- **Recommended remediation:** Have a reviewer inspect the source context and determine a weakness-specific remediation before release.

**Evidence and explanation:**

The finding is in test-only code; confirm it is not shipped in production.
Severity rationale: Context indicates the reported pattern is likely safe, so impact is rated low pending human confirmation.
Confidence rationale: The contextual evidence supports a likely false-positive verdict, not a confirmed vulnerability.

**Code context reviewed:**

```

def test_bandit_timeout_is_failed(monkeypatch):
    installed(monkeypatch, bandit_mod)
    exc = subprocess.TimeoutExpired(cmd="bandit", timeout=1)
    status, _ = bandit_mod.run_bandit(["app.py"], timeout=1, runner=fake_runner(exc=exc))
    assert status.status == "failed" and "timed out" in status.message


def test_bandit_ok_with_findings_exit_code_1(monkeypatch):
    installed(monkeypatch, bandit_mod)
    payload = json.dumps({"results": [{"test_id": "B602"}], "errors": []})
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-066 — assert used · `tests/test_agent_scanners.py:52` · B101</summary>

- **File and lines:** `tests/test_agent_scanners.py:52`
- **Rule / CWE:** B101 / CWE-703
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
- **Human-review status:** pending
- **STRIDE:** Unmapped — No reliable STRIDE category can be assigned from the available finding evidence.
- **Potential impact:** The impact cannot be determined from the available evidence and requires human review.
- **Recommended remediation:** Have a reviewer inspect the source context and determine a weakness-specific remediation before release.

**Evidence and explanation:**

The finding is in test-only code; confirm it is not shipped in production.
Severity rationale: Context indicates the reported pattern is likely safe, so impact is rated low pending human confirmation.
Confidence rationale: The contextual evidence supports a likely false-positive verdict, not a confirmed vulnerability.

**Code context reviewed:**

```

def test_bandit_ok_with_findings_exit_code_1(monkeypatch):
    installed(monkeypatch, bandit_mod)
    payload = json.dumps({"results": [{"test_id": "B602"}], "errors": []})
    status, results = bandit_mod.run_bandit(["app.py"], runner=fake_runner(stdout=payload, returncode=1))
    assert status.status == "ok" and len(results) == 1


def test_bandit_partial_scan_is_reported_as_failed_but_keeps_results(monkeypatch):
    installed(monkeypatch, bandit_mod)
    payload = json.dumps({"results": [{"test_id": "B101"}], "errors": [{"filename": "bad.py", "reason": "syntax"}]})
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-067 — assert used · `tests/test_agent_scanners.py:59` · B101</summary>

- **File and lines:** `tests/test_agent_scanners.py:59`
- **Rule / CWE:** B101 / CWE-703
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
- **Human-review status:** pending
- **STRIDE:** Unmapped — No reliable STRIDE category can be assigned from the available finding evidence.
- **Potential impact:** The impact cannot be determined from the available evidence and requires human review.
- **Recommended remediation:** Have a reviewer inspect the source context and determine a weakness-specific remediation before release.

**Evidence and explanation:**

The finding is in test-only code; confirm it is not shipped in production.
Severity rationale: Context indicates the reported pattern is likely safe, so impact is rated low pending human confirmation.
Confidence rationale: The contextual evidence supports a likely false-positive verdict, not a confirmed vulnerability.

**Code context reviewed:**

```

def test_bandit_partial_scan_is_reported_as_failed_but_keeps_results(monkeypatch):
    installed(monkeypatch, bandit_mod)
    payload = json.dumps({"results": [{"test_id": "B101"}], "errors": [{"filename": "bad.py", "reason": "syntax"}]})
    status, results = bandit_mod.run_bandit(["bad.py", "ok.py"], runner=fake_runner(stdout=payload))
    assert status.status == "failed" and "bad.py" in status.message and len(results) == 1


def test_bandit_no_files_does_not_run(monkeypatch):
    status, results = bandit_mod.run_bandit([], runner=fake_runner(exc=AssertionError("must not run")))
    assert status.status == "ok" and results == []
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-068 — assert used · `tests/test_agent_scanners.py:64` · B101</summary>

- **File and lines:** `tests/test_agent_scanners.py:64`
- **Rule / CWE:** B101 / CWE-703
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
- **Human-review status:** pending
- **STRIDE:** Unmapped — No reliable STRIDE category can be assigned from the available finding evidence.
- **Potential impact:** The impact cannot be determined from the available evidence and requires human review.
- **Recommended remediation:** Have a reviewer inspect the source context and determine a weakness-specific remediation before release.

**Evidence and explanation:**

The finding is in test-only code; confirm it is not shipped in production.
Severity rationale: Context indicates the reported pattern is likely safe, so impact is rated low pending human confirmation.
Confidence rationale: The contextual evidence supports a likely false-positive verdict, not a confirmed vulnerability.

**Code context reviewed:**

```
    assert status.status == "failed" and "bad.py" in status.message and len(results) == 1


def test_bandit_no_files_does_not_run(monkeypatch):
    status, results = bandit_mod.run_bandit([], runner=fake_runner(exc=AssertionError("must not run")))
    assert status.status == "ok" and results == []


def test_pip_audit_not_installed(monkeypatch):
    monkeypatch.setattr(pip_mod, "tool_command", lambda *a: None)
    status, deps = pip_mod.run_pip_audit()
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-069 — assert used · `tests/test_agent_scanners.py:70` · B101</summary>

- **File and lines:** `tests/test_agent_scanners.py:70`
- **Rule / CWE:** B101 / CWE-703
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
- **Human-review status:** pending
- **STRIDE:** Unmapped — No reliable STRIDE category can be assigned from the available finding evidence.
- **Potential impact:** The impact cannot be determined from the available evidence and requires human review.
- **Recommended remediation:** Have a reviewer inspect the source context and determine a weakness-specific remediation before release.

**Evidence and explanation:**

The finding is in test-only code; confirm it is not shipped in production.
Severity rationale: Context indicates the reported pattern is likely safe, so impact is rated low pending human confirmation.
Confidence rationale: The contextual evidence supports a likely false-positive verdict, not a confirmed vulnerability.

**Code context reviewed:**

```


def test_pip_audit_not_installed(monkeypatch):
    monkeypatch.setattr(pip_mod, "tool_command", lambda *a: None)
    status, deps = pip_mod.run_pip_audit()
    assert status.status == "unavailable" and deps == []


def test_pip_audit_network_failure_is_failed(monkeypatch):
    installed(monkeypatch, pip_mod)
    status, deps = pip_mod.run_pip_audit(runner=fake_runner(stdout="", stderr="Connection error", returncode=1))
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-070 — assert used · `tests/test_agent_scanners.py:76` · B101</summary>

- **File and lines:** `tests/test_agent_scanners.py:76`
- **Rule / CWE:** B101 / CWE-703
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
- **Human-review status:** pending
- **STRIDE:** Unmapped — No reliable STRIDE category can be assigned from the available finding evidence.
- **Potential impact:** The impact cannot be determined from the available evidence and requires human review.
- **Recommended remediation:** Have a reviewer inspect the source context and determine a weakness-specific remediation before release.

**Evidence and explanation:**

The finding is in test-only code; confirm it is not shipped in production.
Severity rationale: Context indicates the reported pattern is likely safe, so impact is rated low pending human confirmation.
Confidence rationale: The contextual evidence supports a likely false-positive verdict, not a confirmed vulnerability.

**Code context reviewed:**

```


def test_pip_audit_network_failure_is_failed(monkeypatch):
    installed(monkeypatch, pip_mod)
    status, deps = pip_mod.run_pip_audit(runner=fake_runner(stdout="", stderr="Connection error", returncode=1))
    assert status.status == "failed" and "Connection error" in status.message and deps == []


def test_pip_audit_parses_both_json_shapes(monkeypatch):
    installed(monkeypatch, pip_mod)
    dep = {"name": "flask", "version": "2.0.1", "vulns": []}
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-071 — assert used · `tests/test_agent_scanners.py:84` · B101</summary>

- **File and lines:** `tests/test_agent_scanners.py:84`
- **Rule / CWE:** B101 / CWE-703
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
- **Human-review status:** pending
- **STRIDE:** Unmapped — No reliable STRIDE category can be assigned from the available finding evidence.
- **Potential impact:** The impact cannot be determined from the available evidence and requires human review.
- **Recommended remediation:** Have a reviewer inspect the source context and determine a weakness-specific remediation before release.

**Evidence and explanation:**

The finding is in test-only code; confirm it is not shipped in production.
Severity rationale: Context indicates the reported pattern is likely safe, so impact is rated low pending human confirmation.
Confidence rationale: The contextual evidence supports a likely false-positive verdict, not a confirmed vulnerability.

**Code context reviewed:**

```
def test_pip_audit_parses_both_json_shapes(monkeypatch):
    installed(monkeypatch, pip_mod)
    dep = {"name": "flask", "version": "2.0.1", "vulns": []}
    for payload in (json.dumps({"dependencies": [dep]}), json.dumps([dep])):
        status, deps = pip_mod.run_pip_audit(runner=fake_runner(stdout=payload, returncode=1))
        assert status.status == "ok" and deps == [dep]


def test_tool_command_returns_none_for_unknown_tool():
    assert tool_command("definitely-not-a-real-tool-xyz", "definitely_not_a_module_xyz") is None
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-072 — assert used · `tests/test_agent_scanners.py:88` · B101</summary>

- **File and lines:** `tests/test_agent_scanners.py:88`
- **Rule / CWE:** B101 / CWE-703
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
- **Human-review status:** pending
- **STRIDE:** Unmapped — No reliable STRIDE category can be assigned from the available finding evidence.
- **Potential impact:** The impact cannot be determined from the available evidence and requires human review.
- **Recommended remediation:** Have a reviewer inspect the source context and determine a weakness-specific remediation before release.

**Evidence and explanation:**

The finding is in test-only code; confirm it is not shipped in production.
Severity rationale: Context indicates the reported pattern is likely safe, so impact is rated low pending human confirmation.
Confidence rationale: The contextual evidence supports a likely false-positive verdict, not a confirmed vulnerability.

**Code context reviewed:**

```
        status, deps = pip_mod.run_pip_audit(runner=fake_runner(stdout=payload, returncode=1))
        assert status.status == "ok" and deps == [dep]


def test_tool_command_returns_none_for_unknown_tool():
    assert tool_command("definitely-not-a-real-tool-xyz", "definitely_not_a_module_xyz") is None
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

</details>
