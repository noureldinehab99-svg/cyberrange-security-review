# Security Review Report

Reviewed changes: `266db73` → `405929d` · generated 2026-12-12T20:42:29+00:00

> This report is advisory. Nothing here was changed, committed or merged by the agent: every finding needs a human decision.

## Summary

| Total | Actionable | Needs review | Likely false positive | Suppressed (human-approved) | Pending human review |
|---|---|---|---|---|---|
| 7 | 0 | 0 | 7 | 0 | 7 |

## Scanner status

| Scanner | Status | Message |
|---|---|---|
| bandit | ok | scanned 2 file(s) |
| pip-audit | ok | not run: requirements.txt not changed |

## Not scanned

- **pip-audit** (requirements.txt): requirements.txt not changed

## Findings requiring review

No actionable or needs-review findings on the changed lines.

## Likely false positives

7 finding(s) look safe from the surrounding code. Expand to check the reasoning; approve one with `approve-fp` only after you agree.

<details>
<summary><code>tests/test_F02_session_secret.py</code> · B404 · 1 finding(s) (SA-001) · blacklist</summary>

<details>
<summary>SA-001 — blacklist · `tests/test_F02_session_secret.py:2` · B404</summary>

- **File and lines:** `tests/test_F02_session_secret.py:2`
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
import os
import subprocess
import sys
from pathlib import Path

from flask import Flask

```

**Scanner explanation:** Consider possible security implications associated with the subprocess module.

</details>

</details>

<details>
<summary><code>tests/test_F02_session_secret.py</code> · B105 · 1 finding(s) (SA-002) · hardcoded password string</summary>

<details>
<summary>SA-002 — hardcoded password string · `tests/test_F02_session_secret.py:8` · B105</summary>

- **File and lines:** `tests/test_F02_session_secret.py:8`
- **Rule / CWE:** B105 / CWE-259
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
- **Human-review status:** pending
- **STRIDE:** Information Disclosure — A hard-coded password or secret can expose protected data or access.
- **Potential impact:** Credentials may be recovered from source code and reused to access protected systems or data.
- **Recommended remediation:** Remove the literal secret, rotate it, and load secrets from environment variables or a secret manager.

**Evidence and explanation:**

The finding is in test-only code; confirm it is not shipped in production.
Severity rationale: Context indicates the reported pattern is likely safe, so impact is rated low pending human confirmation.
Confidence rationale: The contextual evidence supports a likely false-positive verdict, not a confirmed vulnerability.

**Code context reviewed:**

```
import sys
from pathlib import Path

from flask import Flask

OLD_SECRET_KEY = "cyberrange-dev-secret-change-me"


def test_forged_session_signed_with_old_secret_is_rejected(client):
    attacker_app = Flask(__name__)
    attacker_app.config["SECRET_KEY"] = OLD_SECRET_KEY
```

**Scanner explanation:** Possible hardcoded password: 'cyberrange-dev-secret-change-me'

</details>

</details>

<details>
<summary><code>tests/test_F02_session_secret.py</code> · B101 · 4 finding(s) (SA-003, SA-004, SA-006, SA-007) · assert used</summary>

<details>
<summary>SA-003 — assert used · `tests/test_F02_session_secret.py:24` · B101</summary>

- **File and lines:** `tests/test_F02_session_secret.py:24`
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

    client.set_cookie("session", forged_cookie)

    response = client.get("/dashboard", follow_redirects=False)

    assert response.status_code == 302
    assert response.location.endswith("/login")


def test_app_refuses_to_start_without_secret_key():
    env = os.environ.copy()
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-004 — assert used · `tests/test_F02_session_secret.py:25` · B101</summary>

- **File and lines:** `tests/test_F02_session_secret.py:25`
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
    client.set_cookie("session", forged_cookie)

    response = client.get("/dashboard", follow_redirects=False)

    assert response.status_code == 302
    assert response.location.endswith("/login")


def test_app_refuses_to_start_without_secret_key():
    env = os.environ.copy()
    env.pop("SECRET_KEY", None)
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-006 — assert used · `tests/test_F02_session_secret.py:43` · B101</summary>

- **File and lines:** `tests/test_F02_session_secret.py:43`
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
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode != 0
    assert "SECRET_KEY environment variable must be set." in result.stderr
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-007 — assert used · `tests/test_F02_session_secret.py:44` · B101</summary>

- **File and lines:** `tests/test_F02_session_secret.py:44`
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
        text=True,
        check=False,
    )

    assert result.returncode != 0
    assert "SECRET_KEY environment variable must be set." in result.stderr
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

</details>

<details>
<summary><code>tests/test_F02_session_secret.py</code> · B603 · 1 finding(s) (SA-005) · subprocess without shell equals true</summary>

<details>
<summary>SA-005 — subprocess without shell equals true · `tests/test_F02_session_secret.py:34-41` · B603</summary>

- **File and lines:** `tests/test_F02_session_secret.py:34-41`
- **Rule / CWE:** B603 / CWE-78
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
    env = os.environ.copy()
    env.pop("SECRET_KEY", None)

    project_root = Path(__file__).resolve().parents[1]

    result = subprocess.run(
        [sys.executable, "-c", "import app"],
        cwd=project_root,
        env=env,
        capture_output=True,
        text=True,
```

**Scanner explanation:** subprocess call - check for execution of untrusted input.

</details>

</details>
