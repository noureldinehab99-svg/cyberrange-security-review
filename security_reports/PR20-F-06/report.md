# Security Review Report

Reviewed changes: `4e5062e8334bb4488f9a466f2ddfc2f175a3c711` → `37908b040c87d1bae20560166fe8af927990e6be` · generated 2026-12-12T18:15:46+00:00

> This report is advisory. Nothing here was changed, committed or merged by the agent: every finding needs a human decision.

## Summary

| Total | Actionable | Needs review | Likely false positive | Suppressed (human-approved) | Pending human review |
|---|---|---|---|---|---|
| 13 | 0 | 1 | 12 | 0 | 13 |

## Scanner status

| Scanner | Status | Message |
|---|---|---|
| bandit | ok | scanned 2 file(s) |
| pip-audit | ok | not run: requirements.txt not changed |

## Not scanned

- **pip-audit** (requirements.txt): requirements.txt not changed

## Findings requiring review

### SA-001 — flask debug true
- **File and lines:** `app.py:458`
- **Rule / CWE:** B201 / CWE-94
- **Reported by:** bandit
- **Severity:** unknown
- **Confidence:** low
- **Verdict:** needs_review
- **Human-review status:** pending
- **STRIDE:** Information Disclosure — Debug mode can disclose internal application details and diagnostic data.
- **Potential impact:** Diagnostic information or interactive debugging capabilities may expose internal application state.
- **Recommended remediation:** Disable debug mode in deployed environments and keep development-only launch settings out of production.

**Evidence and explanation:**

Debug mode appears in a main-guarded launch; deployment exposure is not established.
Severity rationale: The source context is insufficient to determine reliable impact.
Confidence rationale: The evidence is incomplete or ambiguous; a human reviewer must decide.

**Code context reviewed:**

```
      ON users.id=submissions.user_id WHERE submissions.team_id=? ORDER BY submissions.id DESC""",(tid,)).fetchall()
    return jsonify([dict(r) for r in rows])

if __name__=="__main__":
    with app.app_context(): setup()
    app.run(host="127.0.0.1",port=5000,debug=True)
```

**Scanner explanation:** A Flask app appears to be run with debug=True, which exposes the Werkzeug debugger and allows the execution of arbitrary code.

## Likely false positives

12 finding(s) look safe from the surrounding code. Expand to check the reasoning; approve one with `approve-fp` only after you agree.

<details>
<summary><code>tests/test_F06_team_activity.py</code> · B101 · 12 finding(s) (SA-002, SA-003, SA-004, SA-005, SA-006, SA-007, SA-008, SA-009, SA-010, SA-011, SA-012, SA-013) · assert used</summary>

<details>
<summary>SA-002 — assert used · `tests/test_F06_team_activity.py:18` · B101</summary>

- **File and lines:** `tests/test_F06_team_activity.py:18`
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

def test_outsider_cannot_read_other_team_activity(app, client):
    _prepare(app, client)
    login_as(client, "omar")  # omar is in team 2, not team 1
    r = client.get("/api/team/1/activity")
    assert r.status_code == 404
    assert "flag{" not in r.get_data(as_text=True)


def test_outsider_cannot_open_other_team_page(app, client):
    _prepare(app, client)
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-003 — assert used · `tests/test_F06_team_activity.py:19` · B101</summary>

- **File and lines:** `tests/test_F06_team_activity.py:19`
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
def test_outsider_cannot_read_other_team_activity(app, client):
    _prepare(app, client)
    login_as(client, "omar")  # omar is in team 2, not team 1
    r = client.get("/api/team/1/activity")
    assert r.status_code == 404
    assert "flag{" not in r.get_data(as_text=True)


def test_outsider_cannot_open_other_team_page(app, client):
    _prepare(app, client)
    login_as(client, "omar")
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-004 — assert used · `tests/test_F06_team_activity.py:25` · B101</summary>

- **File and lines:** `tests/test_F06_team_activity.py:25`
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


def test_outsider_cannot_open_other_team_page(app, client):
    _prepare(app, client)
    login_as(client, "omar")
    assert client.get("/team/1").status_code == 404


def test_unknown_team_looks_the_same_as_forbidden_team(app, client):
    _prepare(app, client)
    login_as(client, "omar")
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-005 — assert used · `tests/test_F06_team_activity.py:31` · B101</summary>

- **File and lines:** `tests/test_F06_team_activity.py:31`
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


def test_unknown_team_looks_the_same_as_forbidden_team(app, client):
    _prepare(app, client)
    login_as(client, "omar")
    assert client.get("/api/team/999/activity").status_code == client.get("/api/team/1/activity").status_code


def test_member_can_read_own_team_activity_without_flag_text(app, client):
    _prepare(app, client)
    login_as(client, "maya")
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-006 — assert used · `tests/test_F06_team_activity.py:38` · B101</summary>

- **File and lines:** `tests/test_F06_team_activity.py:38`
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

def test_member_can_read_own_team_activity_without_flag_text(app, client):
    _prepare(app, client)
    login_as(client, "maya")
    r = client.get("/api/team/1/activity")
    assert r.status_code == 200
    data = r.get_json()
    assert len(data) == 1 and data[0]["username"] == "maya" and data[0]["is_correct"] == 1
    assert "submitted_flag" not in data[0]
    assert "flag{" not in r.get_data(as_text=True)

```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-007 — assert used · `tests/test_F06_team_activity.py:40` · B101</summary>

- **File and lines:** `tests/test_F06_team_activity.py:40`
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
    _prepare(app, client)
    login_as(client, "maya")
    r = client.get("/api/team/1/activity")
    assert r.status_code == 200
    data = r.get_json()
    assert len(data) == 1 and data[0]["username"] == "maya" and data[0]["is_correct"] == 1
    assert "submitted_flag" not in data[0]
    assert "flag{" not in r.get_data(as_text=True)


def test_member_can_open_own_team_page(app, client):
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-008 — assert used · `tests/test_F06_team_activity.py:41` · B101</summary>

- **File and lines:** `tests/test_F06_team_activity.py:41`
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
    login_as(client, "maya")
    r = client.get("/api/team/1/activity")
    assert r.status_code == 200
    data = r.get_json()
    assert len(data) == 1 and data[0]["username"] == "maya" and data[0]["is_correct"] == 1
    assert "submitted_flag" not in data[0]
    assert "flag{" not in r.get_data(as_text=True)


def test_member_can_open_own_team_page(app, client):
    _prepare(app, client)
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-009 — assert used · `tests/test_F06_team_activity.py:42` · B101</summary>

- **File and lines:** `tests/test_F06_team_activity.py:42`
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
    r = client.get("/api/team/1/activity")
    assert r.status_code == 200
    data = r.get_json()
    assert len(data) == 1 and data[0]["username"] == "maya" and data[0]["is_correct"] == 1
    assert "submitted_flag" not in data[0]
    assert "flag{" not in r.get_data(as_text=True)


def test_member_can_open_own_team_page(app, client):
    _prepare(app, client)
    login_as(client, "maya")
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-010 — assert used · `tests/test_F06_team_activity.py:48` · B101</summary>

- **File and lines:** `tests/test_F06_team_activity.py:48`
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


def test_member_can_open_own_team_page(app, client):
    _prepare(app, client)
    login_as(client, "maya")
    assert client.get("/team/1").status_code == 200


def test_admin_can_read_any_team(app, client):
    _prepare(app, client)
    login_as(client, "admin")
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-011 — assert used · `tests/test_F06_team_activity.py:54` · B101</summary>

- **File and lines:** `tests/test_F06_team_activity.py:54`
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


def test_admin_can_read_any_team(app, client):
    _prepare(app, client)
    login_as(client, "admin")
    assert client.get("/api/team/1/activity").status_code == 200
    assert client.get("/team/1").status_code == 200


def test_anonymous_is_redirected_to_login(app, client):
    _prepare(app, client)
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-012 — assert used · `tests/test_F06_team_activity.py:55` · B101</summary>

- **File and lines:** `tests/test_F06_team_activity.py:55`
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

def test_admin_can_read_any_team(app, client):
    _prepare(app, client)
    login_as(client, "admin")
    assert client.get("/api/team/1/activity").status_code == 200
    assert client.get("/team/1").status_code == 200


def test_anonymous_is_redirected_to_login(app, client):
    _prepare(app, client)
    assert client.get("/api/team/1/activity").status_code == 302
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-013 — assert used · `tests/test_F06_team_activity.py:60` · B101</summary>

- **File and lines:** `tests/test_F06_team_activity.py:60`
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
    assert client.get("/team/1").status_code == 200


def test_anonymous_is_redirected_to_login(app, client):
    _prepare(app, client)
    assert client.get("/api/team/1/activity").status_code == 302
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

</details>
