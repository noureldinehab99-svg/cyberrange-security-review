# Security Review Report

Reviewed changes: `5695cff` → `02a3f68` · generated 2026-12-12T20:42:28+00:00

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
<summary><code>tests/test_F01_login_sqli.py</code> · B105 · 2 finding(s) (SA-001, SA-004) · hardcoded password string</summary>

<details>
<summary>SA-001 — hardcoded password string · `tests/test_F01_login_sqli.py:8-11` · B105</summary>

- **File and lines:** `tests/test_F01_login_sqli.py:8-11`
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


def test_login_sql_injection_payload_does_not_authenticate(client):
    response = client.post(
        "/login",
        data={
            "identity": "' OR 1=1 --",
            "password": "AdminPass!2026",
        },
        follow_redirects=True,
    )
```

**Scanner explanation:** Possible hardcoded password: 'AdminPass!2026'

</details>

<details>
<summary>SA-004 — hardcoded password string · `tests/test_F01_login_sqli.py:22-25` · B105</summary>

- **File and lines:** `tests/test_F01_login_sqli.py:22-25`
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


def test_login_with_valid_credentials_still_works(client):
    response = client.post(
        "/login",
        data={
            "identity": "admin",
            "password": "AdminPass!2026",
        },
        follow_redirects=True,
    )
```

**Scanner explanation:** Possible hardcoded password: 'AdminPass!2026'

</details>

</details>

<details>
<summary><code>tests/test_F01_login_sqli.py</code> · B101 · 5 finding(s) (SA-002, SA-003, SA-005, SA-006, SA-007) · assert used</summary>

<details>
<summary>SA-002 — assert used · `tests/test_F01_login_sqli.py:15` · B101</summary>

- **File and lines:** `tests/test_F01_login_sqli.py:15`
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
            "password": "AdminPass!2026",
        },
        follow_redirects=True,
    )

    assert b"Invalid credentials." in response.data
    assert b"Dashboard" not in response.data


def test_login_with_valid_credentials_still_works(client):
    response = client.post(
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-003 — assert used · `tests/test_F01_login_sqli.py:16` · B101</summary>

- **File and lines:** `tests/test_F01_login_sqli.py:16`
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
        },
        follow_redirects=True,
    )

    assert b"Invalid credentials." in response.data
    assert b"Dashboard" not in response.data


def test_login_with_valid_credentials_still_works(client):
    response = client.post(
        "/login",
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-005 — assert used · `tests/test_F01_login_sqli.py:29` · B101</summary>

- **File and lines:** `tests/test_F01_login_sqli.py:29`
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
            "password": "AdminPass!2026",
        },
        follow_redirects=True,
    )

    assert response.status_code == 200
    assert response.request.path == "/dashboard"
    assert b"Welcome!" in response.data
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-006 — assert used · `tests/test_F01_login_sqli.py:30` · B101</summary>

- **File and lines:** `tests/test_F01_login_sqli.py:30`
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
        },
        follow_redirects=True,
    )

    assert response.status_code == 200
    assert response.request.path == "/dashboard"
    assert b"Welcome!" in response.data
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-007 — assert used · `tests/test_F01_login_sqli.py:31` · B101</summary>

- **File and lines:** `tests/test_F01_login_sqli.py:31`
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
        follow_redirects=True,
    )

    assert response.status_code == 200
    assert response.request.path == "/dashboard"
    assert b"Welcome!" in response.data
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

</details>
