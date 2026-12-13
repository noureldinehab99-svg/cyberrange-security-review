# Security Review Report

Reviewed changes: `c6ab2bf` → `4e5062e` · generated 2026-12-12T20:42:38+00:00

> This report is advisory. Nothing here was changed, committed or merged by the agent: every finding needs a human decision.

## Summary

| Total | Actionable | Needs review | Likely false positive | Suppressed (human-approved) | Pending human review |
|---|---|---|---|---|---|
| 186 | 0 | 0 | 186 | 0 | 186 |

## Scanner status

| Scanner | Status | Message |
|---|---|---|
| bandit | ok | scanned 13 file(s) |
| pip-audit | ok | not run: requirements.txt not changed |

## Not scanned

- **pip-audit** (requirements.txt): requirements.txt not changed

## Findings requiring review

No actionable or needs-review findings on the changed lines.

## Likely false positives

186 finding(s) look safe from the surrounding code. Expand to check the reasoning; approve one with `approve-fp` only after you agree.

<details>
<summary><code>tests/test_F05_flag_submission.py</code> · B101 · 48 finding(s) (SA-001, SA-002, SA-003, SA-004, SA-005, SA-006, SA-007, SA-008, SA-009, SA-010, SA-011, SA-012, SA-013, SA-014, SA-015, SA-016, SA-017, SA-018, SA-019, SA-020, SA-021, SA-022, SA-023, SA-024, SA-025, SA-026, SA-027, SA-028, SA-029, SA-030, SA-031, SA-032, SA-033, SA-034, SA-035, SA-036, SA-037, SA-038, SA-039, SA-040, SA-041, SA-042, SA-043, SA-044, SA-045, SA-046, SA-047, SA-048) · assert used</summary>

<details>
<summary>SA-001 — assert used · `tests/test_F05_flag_submission.py:37` · B101</summary>

- **File and lines:** `tests/test_F05_flag_submission.py:37`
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


def test_correct_flag_records_submission_and_awards_points_once(client, app):
    login_as(client, "maya")
    response = _submit(client)
    assert response.status_code == 302
    assert _count(app, "SELECT COUNT(*) FROM submissions WHERE challenge_id=1 AND is_correct=1") == 1
    assert _count(app, "SELECT SUM(points_awarded) FROM solves WHERE team_id=1 AND challenge_id=1") == 100


def test_repeated_correct_flag_does_not_duplicate_solve_or_points(client, app):
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-002 — assert used · `tests/test_F05_flag_submission.py:38` · B101</summary>

- **File and lines:** `tests/test_F05_flag_submission.py:38`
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

def test_correct_flag_records_submission_and_awards_points_once(client, app):
    login_as(client, "maya")
    response = _submit(client)
    assert response.status_code == 302
    assert _count(app, "SELECT COUNT(*) FROM submissions WHERE challenge_id=1 AND is_correct=1") == 1
    assert _count(app, "SELECT SUM(points_awarded) FROM solves WHERE team_id=1 AND challenge_id=1") == 100


def test_repeated_correct_flag_does_not_duplicate_solve_or_points(client, app):
    login_as(client, "maya")
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-003 — assert used · `tests/test_F05_flag_submission.py:39` · B101</summary>

- **File and lines:** `tests/test_F05_flag_submission.py:39`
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
def test_correct_flag_records_submission_and_awards_points_once(client, app):
    login_as(client, "maya")
    response = _submit(client)
    assert response.status_code == 302
    assert _count(app, "SELECT COUNT(*) FROM submissions WHERE challenge_id=1 AND is_correct=1") == 1
    assert _count(app, "SELECT SUM(points_awarded) FROM solves WHERE team_id=1 AND challenge_id=1") == 100


def test_repeated_correct_flag_does_not_duplicate_solve_or_points(client, app):
    login_as(client, "maya")
    _submit(client)
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-004 — assert used · `tests/test_F05_flag_submission.py:47` · B101</summary>

- **File and lines:** `tests/test_F05_flag_submission.py:47`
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
def test_repeated_correct_flag_does_not_duplicate_solve_or_points(client, app):
    login_as(client, "maya")
    _submit(client)
    _submit(client)
    # Decision: repeated correct submissions for an already solved challenge are ignored (not recorded).
    assert _count(app, "SELECT COUNT(*) FROM submissions WHERE challenge_id=1 AND is_correct=1") == 1
    assert _count(app, "SELECT COUNT(*) FROM solves WHERE team_id=1 AND challenge_id=1") == 1
    assert _count(app, "SELECT SUM(points_awarded) FROM solves WHERE team_id=1 AND challenge_id=1") == 100


def test_second_member_of_same_team_cannot_score_same_challenge(client, app):
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-005 — assert used · `tests/test_F05_flag_submission.py:48` · B101</summary>

- **File and lines:** `tests/test_F05_flag_submission.py:48`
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
    _submit(client)
    _submit(client)
    # Decision: repeated correct submissions for an already solved challenge are ignored (not recorded).
    assert _count(app, "SELECT COUNT(*) FROM submissions WHERE challenge_id=1 AND is_correct=1") == 1
    assert _count(app, "SELECT COUNT(*) FROM solves WHERE team_id=1 AND challenge_id=1") == 1
    assert _count(app, "SELECT SUM(points_awarded) FROM solves WHERE team_id=1 AND challenge_id=1") == 100


def test_second_member_of_same_team_cannot_score_same_challenge(client, app):
    _add_second_member(app)
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-006 — assert used · `tests/test_F05_flag_submission.py:49` · B101</summary>

- **File and lines:** `tests/test_F05_flag_submission.py:49`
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
    _submit(client)
    _submit(client)
    # Decision: repeated correct submissions for an already solved challenge are ignored (not recorded).
    assert _count(app, "SELECT COUNT(*) FROM submissions WHERE challenge_id=1 AND is_correct=1") == 1
    assert _count(app, "SELECT COUNT(*) FROM solves WHERE team_id=1 AND challenge_id=1") == 1
    assert _count(app, "SELECT SUM(points_awarded) FROM solves WHERE team_id=1 AND challenge_id=1") == 100


def test_second_member_of_same_team_cannot_score_same_challenge(client, app):
    _add_second_member(app)
    login_as(client, "maya")
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-007 — assert used · `tests/test_F05_flag_submission.py:59` · B101</summary>

- **File and lines:** `tests/test_F05_flag_submission.py:59`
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
    _submit(client)
    client.get("/logout")
    login_as(client, "omar")
    _submit(client)
    assert _count(app, "SELECT COUNT(*) FROM solves WHERE team_id=1 AND challenge_id=1") == 1


def test_incorrect_flag_is_logged_without_points(client, app):
    login_as(client, "maya")
    _submit(client, flag="flag{wrong}")
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-008 — assert used · `tests/test_F05_flag_submission.py:65` · B101</summary>

- **File and lines:** `tests/test_F05_flag_submission.py:65`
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


def test_incorrect_flag_is_logged_without_points(client, app):
    login_as(client, "maya")
    _submit(client, flag="flag{wrong}")
    assert _count(app, "SELECT COUNT(*) FROM submissions WHERE is_correct=0") == 1
    assert _count(app, "SELECT COUNT(*) FROM solves") == 0


def test_failed_guess_limit_returns_429_after_configured_attempts(client, app):
    app.config["FLAG_MAX_FAILED_ATTEMPTS"] = 2
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-009 — assert used · `tests/test_F05_flag_submission.py:66` · B101</summary>

- **File and lines:** `tests/test_F05_flag_submission.py:66`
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

def test_incorrect_flag_is_logged_without_points(client, app):
    login_as(client, "maya")
    _submit(client, flag="flag{wrong}")
    assert _count(app, "SELECT COUNT(*) FROM submissions WHERE is_correct=0") == 1
    assert _count(app, "SELECT COUNT(*) FROM solves") == 0


def test_failed_guess_limit_returns_429_after_configured_attempts(client, app):
    app.config["FLAG_MAX_FAILED_ATTEMPTS"] = 2
    login_as(client, "maya")
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-010 — assert used · `tests/test_F05_flag_submission.py:72` · B101</summary>

- **File and lines:** `tests/test_F05_flag_submission.py:72`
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


def test_failed_guess_limit_returns_429_after_configured_attempts(client, app):
    app.config["FLAG_MAX_FAILED_ATTEMPTS"] = 2
    login_as(client, "maya")
    assert _submit(client, flag="wrong-1").status_code == 302
    assert _submit(client, flag="wrong-2").status_code == 302
    assert _submit(client, flag="wrong-3").status_code == 429
    assert _count(app, "SELECT COUNT(*) FROM submissions WHERE is_correct=0") == 2


```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-011 — assert used · `tests/test_F05_flag_submission.py:73` · B101</summary>

- **File and lines:** `tests/test_F05_flag_submission.py:73`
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

def test_failed_guess_limit_returns_429_after_configured_attempts(client, app):
    app.config["FLAG_MAX_FAILED_ATTEMPTS"] = 2
    login_as(client, "maya")
    assert _submit(client, flag="wrong-1").status_code == 302
    assert _submit(client, flag="wrong-2").status_code == 302
    assert _submit(client, flag="wrong-3").status_code == 429
    assert _count(app, "SELECT COUNT(*) FROM submissions WHERE is_correct=0") == 2


def test_failed_guess_limit_is_shared_by_team_members(client, app):
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-012 — assert used · `tests/test_F05_flag_submission.py:74` · B101</summary>

- **File and lines:** `tests/test_F05_flag_submission.py:74`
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
def test_failed_guess_limit_returns_429_after_configured_attempts(client, app):
    app.config["FLAG_MAX_FAILED_ATTEMPTS"] = 2
    login_as(client, "maya")
    assert _submit(client, flag="wrong-1").status_code == 302
    assert _submit(client, flag="wrong-2").status_code == 302
    assert _submit(client, flag="wrong-3").status_code == 429
    assert _count(app, "SELECT COUNT(*) FROM submissions WHERE is_correct=0") == 2


def test_failed_guess_limit_is_shared_by_team_members(client, app):
    app.config["FLAG_MAX_FAILED_ATTEMPTS"] = 1
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-013 — assert used · `tests/test_F05_flag_submission.py:75` · B101</summary>

- **File and lines:** `tests/test_F05_flag_submission.py:75`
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
    app.config["FLAG_MAX_FAILED_ATTEMPTS"] = 2
    login_as(client, "maya")
    assert _submit(client, flag="wrong-1").status_code == 302
    assert _submit(client, flag="wrong-2").status_code == 302
    assert _submit(client, flag="wrong-3").status_code == 429
    assert _count(app, "SELECT COUNT(*) FROM submissions WHERE is_correct=0") == 2


def test_failed_guess_limit_is_shared_by_team_members(client, app):
    app.config["FLAG_MAX_FAILED_ATTEMPTS"] = 1
    _add_second_member(app)
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-014 — assert used · `tests/test_F05_flag_submission.py:82` · B101</summary>

- **File and lines:** `tests/test_F05_flag_submission.py:82`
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

def test_failed_guess_limit_is_shared_by_team_members(client, app):
    app.config["FLAG_MAX_FAILED_ATTEMPTS"] = 1
    _add_second_member(app)
    login_as(client, "maya")
    assert _submit(client, flag="wrong").status_code == 302
    client.get("/logout")
    login_as(client, "omar")
    assert _submit(client, flag="flag{cookie_crumbs}").status_code == 429
    assert _count(app, "SELECT COUNT(*) FROM solves") == 0

```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-015 — assert used · `tests/test_F05_flag_submission.py:85` · B101</summary>

- **File and lines:** `tests/test_F05_flag_submission.py:85`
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
    _add_second_member(app)
    login_as(client, "maya")
    assert _submit(client, flag="wrong").status_code == 302
    client.get("/logout")
    login_as(client, "omar")
    assert _submit(client, flag="flag{cookie_crumbs}").status_code == 429
    assert _count(app, "SELECT COUNT(*) FROM solves") == 0


def test_empty_flag_is_rejected_without_submission(client, app):
    login_as(client, "maya")
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-016 — assert used · `tests/test_F05_flag_submission.py:86` · B101</summary>

- **File and lines:** `tests/test_F05_flag_submission.py:86`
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
    assert _submit(client, flag="wrong").status_code == 302
    client.get("/logout")
    login_as(client, "omar")
    assert _submit(client, flag="flag{cookie_crumbs}").status_code == 429
    assert _count(app, "SELECT COUNT(*) FROM solves") == 0


def test_empty_flag_is_rejected_without_submission(client, app):
    login_as(client, "maya")
    assert _submit(client, flag="   ").status_code == 302
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-017 — assert used · `tests/test_F05_flag_submission.py:91` · B101</summary>

- **File and lines:** `tests/test_F05_flag_submission.py:91`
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
    assert _count(app, "SELECT COUNT(*) FROM solves") == 0


def test_empty_flag_is_rejected_without_submission(client, app):
    login_as(client, "maya")
    assert _submit(client, flag="   ").status_code == 302
    assert _count(app, "SELECT COUNT(*) FROM submissions") == 0


def test_unpublished_challenge_cannot_be_submitted(client, app):
    login_as(client, "maya")
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-018 — assert used · `tests/test_F05_flag_submission.py:92` · B101</summary>

- **File and lines:** `tests/test_F05_flag_submission.py:92`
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


def test_empty_flag_is_rejected_without_submission(client, app):
    login_as(client, "maya")
    assert _submit(client, flag="   ").status_code == 302
    assert _count(app, "SELECT COUNT(*) FROM submissions") == 0


def test_unpublished_challenge_cannot_be_submitted(client, app):
    login_as(client, "maya")
    assert _submit(client, challenge_id=3, flag="flag{teams_need_boundaries}").status_code == 404
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-019 — assert used · `tests/test_F05_flag_submission.py:97` · B101</summary>

- **File and lines:** `tests/test_F05_flag_submission.py:97`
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
    assert _count(app, "SELECT COUNT(*) FROM submissions") == 0


def test_unpublished_challenge_cannot_be_submitted(client, app):
    login_as(client, "maya")
    assert _submit(client, challenge_id=3, flag="flag{teams_need_boundaries}").status_code == 404
    assert _count(app, "SELECT COUNT(*) FROM submissions") == 0


def test_user_without_team_cannot_submit(client, app):
    login_as(client, "sara")
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-020 — assert used · `tests/test_F05_flag_submission.py:98` · B101</summary>

- **File and lines:** `tests/test_F05_flag_submission.py:98`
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


def test_unpublished_challenge_cannot_be_submitted(client, app):
    login_as(client, "maya")
    assert _submit(client, challenge_id=3, flag="flag{teams_need_boundaries}").status_code == 404
    assert _count(app, "SELECT COUNT(*) FROM submissions") == 0


def test_user_without_team_cannot_submit(client, app):
    login_as(client, "sara")
    assert _submit(client).status_code == 302
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-021 — assert used · `tests/test_F05_flag_submission.py:103` · B101</summary>

- **File and lines:** `tests/test_F05_flag_submission.py:103`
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
    assert _count(app, "SELECT COUNT(*) FROM submissions") == 0


def test_user_without_team_cannot_submit(client, app):
    login_as(client, "sara")
    assert _submit(client).status_code == 302
    assert _count(app, "SELECT COUNT(*) FROM submissions") == 0


def test_leaderboard_is_scoped_to_requested_competition(client, app):
    import sqlite3
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-022 — assert used · `tests/test_F05_flag_submission.py:104` · B101</summary>

- **File and lines:** `tests/test_F05_flag_submission.py:104`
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


def test_user_without_team_cannot_submit(client, app):
    login_as(client, "sara")
    assert _submit(client).status_code == 302
    assert _count(app, "SELECT COUNT(*) FROM submissions") == 0


def test_leaderboard_is_scoped_to_requested_competition(client, app):
    import sqlite3
    client.get("/login")  # create the isolated test database/schema
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-023 — assert used · `tests/test_F05_flag_submission.py:120` · B101</summary>

- **File and lines:** `tests/test_F05_flag_submission.py:120`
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
    conn.commit()
    conn.close()
    login_as(client, "maya")
    winter = client.get("/leaderboard/1").get_data(as_text=True)
    other = client.get("/leaderboard/2").get_data(as_text=True)
    assert "999" not in winter
    assert "999" in other
    assert "NullPointers" in winter  # teams with no solves in this competition remain visible


def test_unknown_competition_leaderboard_returns_404(client):
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-024 — assert used · `tests/test_F05_flag_submission.py:121` · B101</summary>

- **File and lines:** `tests/test_F05_flag_submission.py:121`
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
    conn.close()
    login_as(client, "maya")
    winter = client.get("/leaderboard/1").get_data(as_text=True)
    other = client.get("/leaderboard/2").get_data(as_text=True)
    assert "999" not in winter
    assert "999" in other
    assert "NullPointers" in winter  # teams with no solves in this competition remain visible


def test_unknown_competition_leaderboard_returns_404(client):
    login_as(client, "maya")
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-025 — assert used · `tests/test_F05_flag_submission.py:122` · B101</summary>

- **File and lines:** `tests/test_F05_flag_submission.py:122`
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
    winter = client.get("/leaderboard/1").get_data(as_text=True)
    other = client.get("/leaderboard/2").get_data(as_text=True)
    assert "999" not in winter
    assert "999" in other
    assert "NullPointers" in winter  # teams with no solves in this competition remain visible


def test_unknown_competition_leaderboard_returns_404(client):
    login_as(client, "maya")
    assert client.get("/leaderboard/999").status_code == 404
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-026 — assert used · `tests/test_F05_flag_submission.py:127` · B101</summary>

- **File and lines:** `tests/test_F05_flag_submission.py:127`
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
    assert "NullPointers" in winter  # teams with no solves in this competition remain visible


def test_unknown_competition_leaderboard_returns_404(client):
    login_as(client, "maya")
    assert client.get("/leaderboard/999").status_code == 404


def test_concurrent_correct_submissions_create_one_solve(app):
    _add_second_member(app)

```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-027 — assert used · `tests/test_F05_flag_submission.py:140` · B101</summary>

- **File and lines:** `tests/test_F05_flag_submission.py:140`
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
        login_as(client, username)
        return _submit(client).status_code

    with ThreadPoolExecutor(max_workers=2) as pool:
        statuses = list(pool.map(submit_as, ["maya", "omar"]))
    assert statuses == [302, 302]
    assert _count(app, "SELECT COUNT(*) FROM solves WHERE team_id=1 AND challenge_id=1") == 1
    # The second request waits for the lock, sees the solve and is ignored: one submission, one solve.
    assert _count(app, "SELECT COUNT(*) FROM submissions WHERE team_id=1 AND challenge_id=1 AND is_correct=1") == 1


```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-028 — assert used · `tests/test_F05_flag_submission.py:141` · B101</summary>

- **File and lines:** `tests/test_F05_flag_submission.py:141`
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
        return _submit(client).status_code

    with ThreadPoolExecutor(max_workers=2) as pool:
        statuses = list(pool.map(submit_as, ["maya", "omar"]))
    assert statuses == [302, 302]
    assert _count(app, "SELECT COUNT(*) FROM solves WHERE team_id=1 AND challenge_id=1") == 1
    # The second request waits for the lock, sees the solve and is ignored: one submission, one solve.
    assert _count(app, "SELECT COUNT(*) FROM submissions WHERE team_id=1 AND challenge_id=1 AND is_correct=1") == 1


def test_overlong_flag_is_rejected(client, app):
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-029 — assert used · `tests/test_F05_flag_submission.py:143` · B101</summary>

- **File and lines:** `tests/test_F05_flag_submission.py:143`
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
    with ThreadPoolExecutor(max_workers=2) as pool:
        statuses = list(pool.map(submit_as, ["maya", "omar"]))
    assert statuses == [302, 302]
    assert _count(app, "SELECT COUNT(*) FROM solves WHERE team_id=1 AND challenge_id=1") == 1
    # The second request waits for the lock, sees the solve and is ignored: one submission, one solve.
    assert _count(app, "SELECT COUNT(*) FROM submissions WHERE team_id=1 AND challenge_id=1 AND is_correct=1") == 1


def test_overlong_flag_is_rejected(client, app):
    login_as(client, "maya")
    assert _submit(client, flag="x" * 251).status_code == 400
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-030 — assert used · `tests/test_F05_flag_submission.py:148` · B101</summary>

- **File and lines:** `tests/test_F05_flag_submission.py:148`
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
    assert _count(app, "SELECT COUNT(*) FROM submissions WHERE team_id=1 AND challenge_id=1 AND is_correct=1") == 1


def test_overlong_flag_is_rejected(client, app):
    login_as(client, "maya")
    assert _submit(client, flag="x" * 251).status_code == 400
    assert _count(app, "SELECT COUNT(*) FROM submissions") == 0


def test_legacy_duplicate_solves_are_deduplicated_and_indexed(app):
    import sqlite3
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-031 — assert used · `tests/test_F05_flag_submission.py:149` · B101</summary>

- **File and lines:** `tests/test_F05_flag_submission.py:149`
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


def test_overlong_flag_is_rejected(client, app):
    login_as(client, "maya")
    assert _submit(client, flag="x" * 251).status_code == 400
    assert _count(app, "SELECT COUNT(*) FROM submissions") == 0


def test_legacy_duplicate_solves_are_deduplicated_and_indexed(app):
    import sqlite3
    app.test_client().get("/login")  # create the isolated test database/schema
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-032 — assert used · `tests/test_F05_flag_submission.py:165` · B101</summary>

- **File and lines:** `tests/test_F05_flag_submission.py:165`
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
    conn.close()
    # setup() is called at the beginning of each request and performs the migration.
    client = app.test_client()
    login_as(client, "maya")
    client.get("/dashboard")
    assert _count(app, "SELECT COUNT(*) FROM solves WHERE team_id=1 AND challenge_id=1") == 1
    assert _count(app, "SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name='uq_solves_team_challenge'") == 1


def test_eight_repeated_correct_submissions_record_one_submission_and_one_solve(client, app):
    login_as(client, "maya")
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-033 — assert used · `tests/test_F05_flag_submission.py:166` · B101</summary>

- **File and lines:** `tests/test_F05_flag_submission.py:166`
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
    # setup() is called at the beginning of each request and performs the migration.
    client = app.test_client()
    login_as(client, "maya")
    client.get("/dashboard")
    assert _count(app, "SELECT COUNT(*) FROM solves WHERE team_id=1 AND challenge_id=1") == 1
    assert _count(app, "SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name='uq_solves_team_challenge'") == 1


def test_eight_repeated_correct_submissions_record_one_submission_and_one_solve(client, app):
    login_as(client, "maya")
    for _ in range(8):
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-034 — assert used · `tests/test_F05_flag_submission.py:172` · B101</summary>

- **File and lines:** `tests/test_F05_flag_submission.py:172`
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


def test_eight_repeated_correct_submissions_record_one_submission_and_one_solve(client, app):
    login_as(client, "maya")
    for _ in range(8):
        assert _submit(client).status_code == 302
    assert _count(app, "SELECT COUNT(*) FROM submissions WHERE team_id=1 AND challenge_id=1") == 1
    assert _count(app, "SELECT COUNT(*) FROM solves WHERE team_id=1 AND challenge_id=1") == 1
    assert _count(app, "SELECT SUM(points_awarded) FROM solves WHERE team_id=1 AND challenge_id=1") == 100


```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-035 — assert used · `tests/test_F05_flag_submission.py:173` · B101</summary>

- **File and lines:** `tests/test_F05_flag_submission.py:173`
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

def test_eight_repeated_correct_submissions_record_one_submission_and_one_solve(client, app):
    login_as(client, "maya")
    for _ in range(8):
        assert _submit(client).status_code == 302
    assert _count(app, "SELECT COUNT(*) FROM submissions WHERE team_id=1 AND challenge_id=1") == 1
    assert _count(app, "SELECT COUNT(*) FROM solves WHERE team_id=1 AND challenge_id=1") == 1
    assert _count(app, "SELECT SUM(points_awarded) FROM solves WHERE team_id=1 AND challenge_id=1") == 100


def test_repeated_correct_submission_tells_the_player_it_is_already_solved(client, app):
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-036 — assert used · `tests/test_F05_flag_submission.py:174` · B101</summary>

- **File and lines:** `tests/test_F05_flag_submission.py:174`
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
def test_eight_repeated_correct_submissions_record_one_submission_and_one_solve(client, app):
    login_as(client, "maya")
    for _ in range(8):
        assert _submit(client).status_code == 302
    assert _count(app, "SELECT COUNT(*) FROM submissions WHERE team_id=1 AND challenge_id=1") == 1
    assert _count(app, "SELECT COUNT(*) FROM solves WHERE team_id=1 AND challenge_id=1") == 1
    assert _count(app, "SELECT SUM(points_awarded) FROM solves WHERE team_id=1 AND challenge_id=1") == 100


def test_repeated_correct_submission_tells_the_player_it_is_already_solved(client, app):
    login_as(client, "maya")
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-037 — assert used · `tests/test_F05_flag_submission.py:175` · B101</summary>

- **File and lines:** `tests/test_F05_flag_submission.py:175`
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
    for _ in range(8):
        assert _submit(client).status_code == 302
    assert _count(app, "SELECT COUNT(*) FROM submissions WHERE team_id=1 AND challenge_id=1") == 1
    assert _count(app, "SELECT COUNT(*) FROM solves WHERE team_id=1 AND challenge_id=1") == 1
    assert _count(app, "SELECT SUM(points_awarded) FROM solves WHERE team_id=1 AND challenge_id=1") == 100


def test_repeated_correct_submission_tells_the_player_it_is_already_solved(client, app):
    login_as(client, "maya")
    _submit(client)
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-038 — assert used · `tests/test_F05_flag_submission.py:182` · B101</summary>

- **File and lines:** `tests/test_F05_flag_submission.py:182`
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

def test_repeated_correct_submission_tells_the_player_it_is_already_solved(client, app):
    login_as(client, "maya")
    _submit(client)
    response = client.post("/submit/1", data={"flag": "flag{cookie_crumbs}"}, follow_redirects=True)
    assert "already solved" in response.get_data(as_text=True)


def test_any_submission_after_the_team_solved_is_ignored_and_not_counted_as_a_guess(client, app):
    app.config["FLAG_MAX_FAILED_ATTEMPTS"] = 1
    login_as(client, "maya")
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-039 — assert used · `tests/test_F05_flag_submission.py:190` · B101</summary>

- **File and lines:** `tests/test_F05_flag_submission.py:190`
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
def test_any_submission_after_the_team_solved_is_ignored_and_not_counted_as_a_guess(client, app):
    app.config["FLAG_MAX_FAILED_ATTEMPTS"] = 1
    login_as(client, "maya")
    _submit(client)
    for _ in range(3):
        assert _submit(client, flag="wrong-after-solve").status_code == 302  # never 429
    assert _count(app, "SELECT COUNT(*) FROM submissions WHERE team_id=1 AND challenge_id=1") == 1
    assert _count(app, "SELECT COUNT(*) FROM submissions WHERE team_id=1 AND challenge_id=1 AND is_correct=0") == 0


def test_teammate_repeating_the_solved_flag_is_ignored(client, app):
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-040 — assert used · `tests/test_F05_flag_submission.py:191` · B101</summary>

- **File and lines:** `tests/test_F05_flag_submission.py:191`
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
    app.config["FLAG_MAX_FAILED_ATTEMPTS"] = 1
    login_as(client, "maya")
    _submit(client)
    for _ in range(3):
        assert _submit(client, flag="wrong-after-solve").status_code == 302  # never 429
    assert _count(app, "SELECT COUNT(*) FROM submissions WHERE team_id=1 AND challenge_id=1") == 1
    assert _count(app, "SELECT COUNT(*) FROM submissions WHERE team_id=1 AND challenge_id=1 AND is_correct=0") == 0


def test_teammate_repeating_the_solved_flag_is_ignored(client, app):
    _add_second_member(app)
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-041 — assert used · `tests/test_F05_flag_submission.py:192` · B101</summary>

- **File and lines:** `tests/test_F05_flag_submission.py:192`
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
    _submit(client)
    for _ in range(3):
        assert _submit(client, flag="wrong-after-solve").status_code == 302  # never 429
    assert _count(app, "SELECT COUNT(*) FROM submissions WHERE team_id=1 AND challenge_id=1") == 1
    assert _count(app, "SELECT COUNT(*) FROM submissions WHERE team_id=1 AND challenge_id=1 AND is_correct=0") == 0


def test_teammate_repeating_the_solved_flag_is_ignored(client, app):
    _add_second_member(app)
    login_as(client, "maya")
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-042 — assert used · `tests/test_F05_flag_submission.py:202` · B101</summary>

- **File and lines:** `tests/test_F05_flag_submission.py:202`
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
    _submit(client)
    client.get("/logout")
    login_as(client, "omar")
    _submit(client)
    assert _count(app, "SELECT COUNT(*) FROM submissions WHERE team_id=1 AND challenge_id=1") == 1
    assert _count(app, "SELECT COUNT(*) FROM solves WHERE team_id=1 AND challenge_id=1") == 1


def test_other_challenge_can_still_be_solved_after_the_first(client, app):
    login_as(client, "maya")
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-043 — assert used · `tests/test_F05_flag_submission.py:203` · B101</summary>

- **File and lines:** `tests/test_F05_flag_submission.py:203`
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
    _submit(client)
    client.get("/logout")
    login_as(client, "omar")
    _submit(client)
    assert _count(app, "SELECT COUNT(*) FROM submissions WHERE team_id=1 AND challenge_id=1") == 1
    assert _count(app, "SELECT COUNT(*) FROM solves WHERE team_id=1 AND challenge_id=1") == 1


def test_other_challenge_can_still_be_solved_after_the_first(client, app):
    login_as(client, "maya")
    _submit(client)
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-044 — assert used · `tests/test_F05_flag_submission.py:210` · B101</summary>

- **File and lines:** `tests/test_F05_flag_submission.py:210`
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

def test_other_challenge_can_still_be_solved_after_the_first(client, app):
    login_as(client, "maya")
    _submit(client)
    _submit(client, challenge_id=2, flag="flag{wrong}")  # a different challenge is not blocked
    assert _count(app, "SELECT COUNT(*) FROM submissions WHERE team_id=1 AND challenge_id=2") == 1


@pytest.mark.parametrize("status", ["closed", "draft"])
def test_submission_to_a_non_open_competition_returns_404_and_records_nothing(client, app, status):
    import sqlite3
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-045 — assert used · `tests/test_F05_flag_submission.py:224` · B101</summary>

- **File and lines:** `tests/test_F05_flag_submission.py:224`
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
        conn.execute("UPDATE competitions SET status=? WHERE id=1", (status,))
        conn.commit()
    finally:
        conn.close()
    login_as(client, "maya")
    assert _submit(client).status_code == 404
    assert _submit(client, flag="wrong").status_code == 404
    assert _count(app, "SELECT COUNT(*) FROM submissions") == 0
    assert _count(app, "SELECT COUNT(*) FROM solves") == 0
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-046 — assert used · `tests/test_F05_flag_submission.py:225` · B101</summary>

- **File and lines:** `tests/test_F05_flag_submission.py:225`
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
        conn.commit()
    finally:
        conn.close()
    login_as(client, "maya")
    assert _submit(client).status_code == 404
    assert _submit(client, flag="wrong").status_code == 404
    assert _count(app, "SELECT COUNT(*) FROM submissions") == 0
    assert _count(app, "SELECT COUNT(*) FROM solves") == 0
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-047 — assert used · `tests/test_F05_flag_submission.py:226` · B101</summary>

- **File and lines:** `tests/test_F05_flag_submission.py:226`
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
    finally:
        conn.close()
    login_as(client, "maya")
    assert _submit(client).status_code == 404
    assert _submit(client, flag="wrong").status_code == 404
    assert _count(app, "SELECT COUNT(*) FROM submissions") == 0
    assert _count(app, "SELECT COUNT(*) FROM solves") == 0
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-048 — assert used · `tests/test_F05_flag_submission.py:227` · B101</summary>

- **File and lines:** `tests/test_F05_flag_submission.py:227`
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
        conn.close()
    login_as(client, "maya")
    assert _submit(client).status_code == 404
    assert _submit(client, flag="wrong").status_code == 404
    assert _count(app, "SELECT COUNT(*) FROM submissions") == 0
    assert _count(app, "SELECT COUNT(*) FROM solves") == 0
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

</details>

<details>
<summary><code>tests/test_member4_agent.py</code> · B101 · 112 finding(s) (SA-049, SA-050, SA-051, SA-052, SA-053, SA-054, SA-055, SA-056, SA-057, SA-058, SA-059, SA-060, SA-061, SA-062, SA-063, SA-064, SA-065, SA-066, SA-067, SA-068, SA-069, SA-070, SA-071, SA-072, SA-073, SA-074, SA-075, SA-076, SA-077, SA-078, SA-079, SA-080, SA-084, SA-085, SA-086, SA-087, SA-088, SA-089, SA-090, SA-091, SA-092, SA-093, SA-094, SA-095, SA-096, SA-097, SA-098, SA-099, SA-100, SA-101, SA-102, SA-103, SA-104, SA-105, SA-106, SA-107, SA-108, SA-109, SA-110, SA-111, SA-112, SA-113, SA-114, SA-115, SA-116, SA-117, SA-118, SA-119, SA-120, SA-121, SA-126, SA-127, SA-128, SA-130, SA-132, SA-133, SA-134, SA-135, SA-136, SA-137, SA-138, SA-139, SA-140, SA-141, SA-142, SA-143, SA-144, SA-145, SA-146, SA-147, SA-148, SA-149, SA-150, SA-151, SA-152, SA-153, SA-154, SA-155, SA-156, SA-157, SA-158, SA-159, SA-160, SA-161, SA-162, SA-163, SA-164, SA-165, SA-166, SA-167, SA-168, SA-169) · assert used</summary>

<details>
<summary>SA-049 — assert used · `tests/test_member4_agent.py:29` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:29`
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
    q = request.args.get("q")
    sql = f"SELECT * FROM users WHERE name = '{q}'"
    return db.execute(sql)
''')
    result = validate_finding({"file": "app.py", "line_start": 4, "rule_id": "B608"}, tmp_path)
    assert result["verdict"] == "actionable"
    assert result["user_input"] is True
    assert "SQL text is dynamically constructed" in result["reasoning"]
    assert len(result["context"].splitlines()) <= 11


```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-050 — assert used · `tests/test_member4_agent.py:30` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:30`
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
    sql = f"SELECT * FROM users WHERE name = '{q}'"
    return db.execute(sql)
''')
    result = validate_finding({"file": "app.py", "line_start": 4, "rule_id": "B608"}, tmp_path)
    assert result["verdict"] == "actionable"
    assert result["user_input"] is True
    assert "SQL text is dynamically constructed" in result["reasoning"]
    assert len(result["context"].splitlines()) <= 11


def test_parameterized_sql_is_likely_false_positive(tmp_path):
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-051 — assert used · `tests/test_member4_agent.py:31` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:31`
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
    return db.execute(sql)
''')
    result = validate_finding({"file": "app.py", "line_start": 4, "rule_id": "B608"}, tmp_path)
    assert result["verdict"] == "actionable"
    assert result["user_input"] is True
    assert "SQL text is dynamically constructed" in result["reasoning"]
    assert len(result["context"].splitlines()) <= 11


def test_parameterized_sql_is_likely_false_positive(tmp_path):
    _source(tmp_path, "db.py", '''def lookup(uid):
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-052 — assert used · `tests/test_member4_agent.py:32` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:32`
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
''')
    result = validate_finding({"file": "app.py", "line_start": 4, "rule_id": "B608"}, tmp_path)
    assert result["verdict"] == "actionable"
    assert result["user_input"] is True
    assert "SQL text is dynamically constructed" in result["reasoning"]
    assert len(result["context"].splitlines()) <= 11


def test_parameterized_sql_is_likely_false_positive(tmp_path):
    _source(tmp_path, "db.py", '''def lookup(uid):
    return db.execute("SELECT * FROM users WHERE id = ?", (uid,))
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-053 — assert used · `tests/test_member4_agent.py:40` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:40`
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
def test_parameterized_sql_is_likely_false_positive(tmp_path):
    _source(tmp_path, "db.py", '''def lookup(uid):
    return db.execute("SELECT * FROM users WHERE id = ?", (uid,))
''')
    result = validate_finding({"file": "db.py", "line_start": 2, "rule_id": "B608"}, tmp_path)
    assert result["verdict"] == "likely_false_positive"


def test_unknown_rule_requires_human_review(tmp_path):
    _source(tmp_path, "x.py", "value = object()\n")
    result = validate_finding({"file": "x.py", "line_start": 1, "rule_id": "UNKNOWN"}, tmp_path)
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-054 — assert used · `tests/test_member4_agent.py:46` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:46`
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


def test_unknown_rule_requires_human_review(tmp_path):
    _source(tmp_path, "x.py", "value = object()\n")
    result = validate_finding({"file": "x.py", "line_start": 1, "rule_id": "UNKNOWN"}, tmp_path)
    assert result["verdict"] == "needs_review"


def test_stride_uses_cwe_and_includes_reason():
    result = map_stride({"cwe": "CWE-862", "rule_id": "unknown"})
    assert result["stride"] == "Elevation of Privilege"
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-055 — assert used · `tests/test_member4_agent.py:51` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:51`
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
    assert result["verdict"] == "needs_review"


def test_stride_uses_cwe_and_includes_reason():
    result = map_stride({"cwe": "CWE-862", "rule_id": "unknown"})
    assert result["stride"] == "Elevation of Privilege"
    assert "authorization" in result["stride_reason"].lower()


def test_severity_and_confidence_use_verdict_and_evidence():
    result = assess({"verdict": "actionable", "rule_id": "B608", "evidence": "user input reaches SQL"})
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-056 — assert used · `tests/test_member4_agent.py:52` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:52`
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


def test_stride_uses_cwe_and_includes_reason():
    result = map_stride({"cwe": "CWE-862", "rule_id": "unknown"})
    assert result["stride"] == "Elevation of Privilege"
    assert "authorization" in result["stride_reason"].lower()


def test_severity_and_confidence_use_verdict_and_evidence():
    result = assess({"verdict": "actionable", "rule_id": "B608", "evidence": "user input reaches SQL"})
    assert result["severity"] == "high"
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-057 — assert used · `tests/test_member4_agent.py:57` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:57`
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
    assert "authorization" in result["stride_reason"].lower()


def test_severity_and_confidence_use_verdict_and_evidence():
    result = assess({"verdict": "actionable", "rule_id": "B608", "evidence": "user input reaches SQL"})
    assert result["severity"] == "high"
    assert result["confidence"] == "high"
    result = assess({"verdict": "needs_review", "rule_id": "unknown"})
    assert result["severity"] == "unknown"
    assert result["confidence"] == "low"

```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-058 — assert used · `tests/test_member4_agent.py:58` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:58`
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


def test_severity_and_confidence_use_verdict_and_evidence():
    result = assess({"verdict": "actionable", "rule_id": "B608", "evidence": "user input reaches SQL"})
    assert result["severity"] == "high"
    assert result["confidence"] == "high"
    result = assess({"verdict": "needs_review", "rule_id": "unknown"})
    assert result["severity"] == "unknown"
    assert result["confidence"] == "low"


```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-059 — assert used · `tests/test_member4_agent.py:60` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:60`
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
def test_severity_and_confidence_use_verdict_and_evidence():
    result = assess({"verdict": "actionable", "rule_id": "B608", "evidence": "user input reaches SQL"})
    assert result["severity"] == "high"
    assert result["confidence"] == "high"
    result = assess({"verdict": "needs_review", "rule_id": "unknown"})
    assert result["severity"] == "unknown"
    assert result["confidence"] == "low"


def test_false_positive_requires_human_approval_and_fingerprint(tmp_path):
    store = tmp_path / "false_positives.json"
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-060 — assert used · `tests/test_member4_agent.py:61` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:61`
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
    result = assess({"verdict": "actionable", "rule_id": "B608", "evidence": "user input reaches SQL"})
    assert result["severity"] == "high"
    assert result["confidence"] == "high"
    result = assess({"verdict": "needs_review", "rule_id": "unknown"})
    assert result["severity"] == "unknown"
    assert result["confidence"] == "low"


def test_false_positive_requires_human_approval_and_fingerprint(tmp_path):
    store = tmp_path / "false_positives.json"
    finding = {"rule_id": "B608", "file": "app.py", "snippet": "query = 'SELECT 1'"}
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-061 — assert used · `tests/test_member4_agent.py:68` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:68`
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
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-062 — assert used · `tests/test_member4_agent.py:69` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:69`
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

```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-063 — assert used · `tests/test_member4_agent.py:71` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:71`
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
    finding = {"rule_id": "B608", "file": "app.py", "snippet": "query = 'SELECT 1'"}
    record = approve_false_positive(finding, "Reviewed and safe", "Reviewer A", "file", store)
    assert record["fingerprint"] == fingerprint(finding)
    assert record["scope"] == "file"
    loaded = load_false_positives(store)
    assert match_approved_fp(finding, loaded) == record
    changed = {**finding, "snippet": "query = 'SELECT 2'"}
    assert match_approved_fp(changed, loaded) is None


def test_rule_scoped_approval_still_stores_fingerprint(tmp_path):
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-064 — assert used · `tests/test_member4_agent.py:73` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:73`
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
    assert record["fingerprint"] == fingerprint(finding)
    assert record["scope"] == "file"
    loaded = load_false_positives(store)
    assert match_approved_fp(finding, loaded) == record
    changed = {**finding, "snippet": "query = 'SELECT 2'"}
    assert match_approved_fp(changed, loaded) is None


def test_rule_scoped_approval_still_stores_fingerprint(tmp_path):
    store = tmp_path / "false_positives.json"
    finding = {"rule_id": "B101", "file": "tests/test_x.py", "snippet": "assert True"}
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-065 — assert used · `tests/test_member4_agent.py:80` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:80`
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

def test_rule_scoped_approval_still_stores_fingerprint(tmp_path):
    store = tmp_path / "false_positives.json"
    finding = {"rule_id": "B101", "file": "tests/test_x.py", "snippet": "assert True"}
    record = approve_false_positive(finding, "Test assertion", "Reviewer B", "rule", store)
    assert record["fingerprint"]
    assert match_approved_fp({**finding, "file": "another.py"}, [record]) == record


def test_finalize_writes_complete_reports_and_not_scanned_section(tmp_path):
    repo = tmp_path / "repo"
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-066 — assert used · `tests/test_member4_agent.py:81` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:81`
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
def test_rule_scoped_approval_still_stores_fingerprint(tmp_path):
    store = tmp_path / "false_positives.json"
    finding = {"rule_id": "B101", "file": "tests/test_x.py", "snippet": "assert True"}
    record = approve_false_positive(finding, "Test assertion", "Reviewer B", "rule", store)
    assert record["fingerprint"]
    assert match_approved_fp({**finding, "file": "another.py"}, [record]) == record


def test_finalize_writes_complete_reports_and_not_scanned_section(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-067 — assert used · `tests/test_member4_agent.py:106` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:106`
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
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-068 — assert used · `tests/test_member4_agent.py:107` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:107`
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
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-069 — assert used · `tests/test_member4_agent.py:108` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:108`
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

```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-070 — assert used · `tests/test_member4_agent.py:109` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:109`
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
    data = json.loads(js.read_text(encoding="utf-8"))
    item = findings[0]
    assert item["verdict"] == "actionable"
    assert item["stride"] == "Elevation of Privilege"
    assert item["status"] == "pending"
    assert item["potential_impact"] and item["recommended_remediation"]
    assert "Not scanned" in report and "pip-audit" in report
    assert "STRIDE" in report and "Confidence" in report
    assert data["findings"][0]["id"] == "SA-001"


```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-071 — assert used · `tests/test_member4_agent.py:110` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:110`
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
    item = findings[0]
    assert item["verdict"] == "actionable"
    assert item["stride"] == "Elevation of Privilege"
    assert item["status"] == "pending"
    assert item["potential_impact"] and item["recommended_remediation"]
    assert "Not scanned" in report and "pip-audit" in report
    assert "STRIDE" in report and "Confidence" in report
    assert data["findings"][0]["id"] == "SA-001"


def test_report_writer_refuses_output_outside_security_reports(tmp_path):
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-072 — assert used · `tests/test_member4_agent.py:111` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:111`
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
    assert item["verdict"] == "actionable"
    assert item["stride"] == "Elevation of Privilege"
    assert item["status"] == "pending"
    assert item["potential_impact"] and item["recommended_remediation"]
    assert "Not scanned" in report and "pip-audit" in report
    assert "STRIDE" in report and "Confidence" in report
    assert data["findings"][0]["id"] == "SA-001"


def test_report_writer_refuses_output_outside_security_reports(tmp_path):
    import pytest
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-073 — assert used · `tests/test_member4_agent.py:112` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:112`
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
    assert item["stride"] == "Elevation of Privilege"
    assert item["status"] == "pending"
    assert item["potential_impact"] and item["recommended_remediation"]
    assert "Not scanned" in report and "pip-audit" in report
    assert "STRIDE" in report and "Confidence" in report
    assert data["findings"][0]["id"] == "SA-001"


def test_report_writer_refuses_output_outside_security_reports(tmp_path):
    import pytest
    with pytest.raises(ValueError):
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-074 — assert used · `tests/test_member4_agent.py:128` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:128`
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
    result = validate_finding({
        "tool": "pip-audit", "sources": ["pip-audit"], "rule_id": "PYSEC-2026-1",
        "title": "Vulnerable dependency: Flask 3.1.0", "file": "requirements.txt",
        "line_start": 1, "line_end": 1, "message": "Fix versions: none published",
    }, tmp_path)
    assert result["verdict"] == "actionable"
    assert "requirements" not in result["reasoning"].lower()
    assert "Flask==3.1.0" in result["context"]


def test_member4_approve_fp_cli_command_writes_only_after_human_command(tmp_path):
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-075 — assert used · `tests/test_member4_agent.py:129` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:129`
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
        "tool": "pip-audit", "sources": ["pip-audit"], "rule_id": "PYSEC-2026-1",
        "title": "Vulnerable dependency: Flask 3.1.0", "file": "requirements.txt",
        "line_start": 1, "line_end": 1, "message": "Fix versions: none published",
    }, tmp_path)
    assert result["verdict"] == "actionable"
    assert "requirements" not in result["reasoning"].lower()
    assert "Flask==3.1.0" in result["context"]


def test_member4_approve_fp_cli_command_writes_only_after_human_command(tmp_path):
    from security_agent.m4_cli import main
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-076 — assert used · `tests/test_member4_agent.py:130` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:130`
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
        "title": "Vulnerable dependency: Flask 3.1.0", "file": "requirements.txt",
        "line_start": 1, "line_end": 1, "message": "Fix versions: none published",
    }, tmp_path)
    assert result["verdict"] == "actionable"
    assert "requirements" not in result["reasoning"].lower()
    assert "Flask==3.1.0" in result["context"]


def test_member4_approve_fp_cli_command_writes_only_after_human_command(tmp_path):
    from security_agent.m4_cli import main
    repo = tmp_path / "repo"
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-077 — assert used · `tests/test_member4_agent.py:145` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:145`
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
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-078 — assert used · `tests/test_member4_agent.py:151` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:151`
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
    code = main([
        "approve-fp", "--input", str(intermediate), "--finding-id", "SA-009",
        "--approved-by", "Reviewer", "--scope", "file",
        "--reason", "This assertion is only test code.", "--repo", str(repo),
    ])
    assert code == 0
    records = json.loads(store.read_text(encoding="utf-8"))
    assert records[0]["approved_by"] == "Reviewer"
    assert records[0]["fingerprint"]


```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-079 — assert used · `tests/test_member4_agent.py:153` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:153`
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
        "--approved-by", "Reviewer", "--scope", "file",
        "--reason", "This assertion is only test code.", "--repo", str(repo),
    ])
    assert code == 0
    records = json.loads(store.read_text(encoding="utf-8"))
    assert records[0]["approved_by"] == "Reviewer"
    assert records[0]["fingerprint"]


def test_member4_pipeline_cli_generates_both_final_reports(tmp_path, monkeypatch):
    import subprocess
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-080 — assert used · `tests/test_member4_agent.py:154` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:154`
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
        "--reason", "This assertion is only test code.", "--repo", str(repo),
    ])
    assert code == 0
    records = json.loads(store.read_text(encoding="utf-8"))
    assert records[0]["approved_by"] == "Reviewer"
    assert records[0]["fingerprint"]


def test_member4_pipeline_cli_generates_both_final_reports(tmp_path, monkeypatch):
    import subprocess
    import security_agent.scanners.bandit_scanner as bandit_module
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-084 — assert used · `tests/test_member4_agent.py:179` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:179`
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
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-085 — assert used · `tests/test_member4_agent.py:180` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:180`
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

```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-086 — assert used · `tests/test_member4_agent.py:181` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:181`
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
    monkeypatch.setattr(bandit_module, "tool_command", lambda *args: None)
    out = repo / "security_reports"
    result = main(["pipeline", "--base", base, "--head", "HEAD", "--repo", str(repo)])
    assert result == 0
    assert (out / "intermediate.json").is_file()
    assert (out / "report.md").is_file()
    assert (out / "report.json").is_file()
    assert "Not scanned" in (out / "report.md").read_text(encoding="utf-8")
    assert not (repo / "security_agent" / "false_positives.json").exists()


```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-087 — assert used · `tests/test_member4_agent.py:182` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:182`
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
    out = repo / "security_reports"
    result = main(["pipeline", "--base", base, "--head", "HEAD", "--repo", str(repo)])
    assert result == 0
    assert (out / "intermediate.json").is_file()
    assert (out / "report.md").is_file()
    assert (out / "report.json").is_file()
    assert "Not scanned" in (out / "report.md").read_text(encoding="utf-8")
    assert not (repo / "security_agent" / "false_positives.json").exists()


# --------------------------------------------------------------------------------------
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-088 — assert used · `tests/test_member4_agent.py:183` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:183`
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
    result = main(["pipeline", "--base", base, "--head", "HEAD", "--repo", str(repo)])
    assert result == 0
    assert (out / "intermediate.json").is_file()
    assert (out / "report.md").is_file()
    assert (out / "report.json").is_file()
    assert "Not scanned" in (out / "report.md").read_text(encoding="utf-8")
    assert not (repo / "security_agent" / "false_positives.json").exists()


# --------------------------------------------------------------------------------------
# Additional coverage: secret validation, STRIDE wording, report layout, rule-scope guard
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-089 — assert used · `tests/test_member4_agent.py:184` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:184`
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
    assert result == 0
    assert (out / "intermediate.json").is_file()
    assert (out / "report.md").is_file()
    assert (out / "report.json").is_file()
    assert "Not scanned" in (out / "report.md").read_text(encoding="utf-8")
    assert not (repo / "security_agent" / "false_positives.json").exists()


# --------------------------------------------------------------------------------------
# Additional coverage: secret validation, STRIDE wording, report layout, rule-scope guard
# --------------------------------------------------------------------------------------
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-090 — assert used · `tests/test_member4_agent.py:194` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:194`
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
# --------------------------------------------------------------------------------------

def test_hardcoded_secret_literal_is_actionable(tmp_path):
    _source(tmp_path, "cfg.py", 'DB_PASSWORD = "hunter2-prod-pass"\n')
    result = validate_finding({"file": "cfg.py", "line_start": 1, "line_end": 1, "rule_id": "B105"}, tmp_path)
    assert result["verdict"] == "actionable"


def test_descriptive_sentence_under_secret_named_key_is_likely_false_positive(tmp_path):
    _source(tmp_path, "texts.py", (
        'IMPACT = {\n'
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-091 — assert used · `tests/test_member4_agent.py:203` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:203`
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
    _source(tmp_path, "texts.py", (
        'IMPACT = {\n'
        '    "hardcoded_secret": "Credentials may be recovered from source code and reused to access data.",\n'
        '}\n'))
    result = validate_finding({"file": "texts.py", "line_start": 1, "line_end": 3, "rule_id": "B105"}, tmp_path)
    assert result["verdict"] == "likely_false_positive"
    assert "descriptive sentence" in result["reasoning"]


def test_secret_from_environment_without_fallback_is_likely_false_positive(tmp_path):
    _source(tmp_path, "env.py", 'import os\nSECRET_KEY = os.environ["SECRET_KEY"]\n')
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-092 — assert used · `tests/test_member4_agent.py:204` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:204`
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
        'IMPACT = {\n'
        '    "hardcoded_secret": "Credentials may be recovered from source code and reused to access data.",\n'
        '}\n'))
    result = validate_finding({"file": "texts.py", "line_start": 1, "line_end": 3, "rule_id": "B105"}, tmp_path)
    assert result["verdict"] == "likely_false_positive"
    assert "descriptive sentence" in result["reasoning"]


def test_secret_from_environment_without_fallback_is_likely_false_positive(tmp_path):
    _source(tmp_path, "env.py", 'import os\nSECRET_KEY = os.environ["SECRET_KEY"]\n')
    result = validate_finding({"file": "env.py", "line_start": 2, "line_end": 2, "rule_id": "B105"}, tmp_path)
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-093 — assert used · `tests/test_member4_agent.py:210` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:210`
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


def test_secret_from_environment_without_fallback_is_likely_false_positive(tmp_path):
    _source(tmp_path, "env.py", 'import os\nSECRET_KEY = os.environ["SECRET_KEY"]\n')
    result = validate_finding({"file": "env.py", "line_start": 2, "line_end": 2, "rule_id": "B105"}, tmp_path)
    assert result["verdict"] == "likely_false_positive"


def test_debug_stride_explanation_is_about_debug_not_credentials():
    result = map_stride({"rule_id": "B201", "cwe": "CWE-94"})
    assert result["stride"] == "Information Disclosure"
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-094 — assert used · `tests/test_member4_agent.py:215` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:215`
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
    assert result["verdict"] == "likely_false_positive"


def test_debug_stride_explanation_is_about_debug_not_credentials():
    result = map_stride({"rule_id": "B201", "cwe": "CWE-94"})
    assert result["stride"] == "Information Disclosure"
    assert "debug" in result["stride_reason"].lower()
    fallback = map_stride({"rule_id": "X1", "cwe": "CWE-489"})
    assert "debug" in fallback["stride_reason"].lower()
    assert "credential" not in fallback["stride_reason"].lower()

```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-095 — assert used · `tests/test_member4_agent.py:216` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:216`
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


def test_debug_stride_explanation_is_about_debug_not_credentials():
    result = map_stride({"rule_id": "B201", "cwe": "CWE-94"})
    assert result["stride"] == "Information Disclosure"
    assert "debug" in result["stride_reason"].lower()
    fallback = map_stride({"rule_id": "X1", "cwe": "CWE-489"})
    assert "debug" in fallback["stride_reason"].lower()
    assert "credential" not in fallback["stride_reason"].lower()


```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-096 — assert used · `tests/test_member4_agent.py:218` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:218`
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
def test_debug_stride_explanation_is_about_debug_not_credentials():
    result = map_stride({"rule_id": "B201", "cwe": "CWE-94"})
    assert result["stride"] == "Information Disclosure"
    assert "debug" in result["stride_reason"].lower()
    fallback = map_stride({"rule_id": "X1", "cwe": "CWE-489"})
    assert "debug" in fallback["stride_reason"].lower()
    assert "credential" not in fallback["stride_reason"].lower()


def _finding(**kw):
    base = {"id": "SA-001", "title": "Title", "file": "app.py", "line_start": 1, "line_end": 1,
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-097 — assert used · `tests/test_member4_agent.py:219` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:219`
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
    result = map_stride({"rule_id": "B201", "cwe": "CWE-94"})
    assert result["stride"] == "Information Disclosure"
    assert "debug" in result["stride_reason"].lower()
    fallback = map_stride({"rule_id": "X1", "cwe": "CWE-489"})
    assert "debug" in fallback["stride_reason"].lower()
    assert "credential" not in fallback["stride_reason"].lower()


def _finding(**kw):
    base = {"id": "SA-001", "title": "Title", "file": "app.py", "line_start": 1, "line_end": 1,
            "severity": "high", "confidence": "high", "verdict": "actionable", "status": "pending",
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-098 — assert used · `tests/test_member4_agent.py:242-243` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:242-243`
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
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-099 — assert used · `tests/test_member4_agent.py:244` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:244`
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
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-100 — assert used · `tests/test_member4_agent.py:245` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:245`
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
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-101 — assert used · `tests/test_member4_agent.py:246` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:246`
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

```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-102 — assert used · `tests/test_member4_agent.py:247` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:247`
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
    assert text.index("## Findings requiring review") < text.index("## Suppressed (human-approved)") \
        < text.index("## Likely false positives")
    assert "### SA-002" in text
    assert "<details>" in text and "SA-001" in text.split("## Likely false positives")[1]
    assert "1 finding(s) (SA-001)" in text
    assert "Approved by:** Reviewer" in text
    summary = json.loads(js.read_text(encoding="utf-8"))["summary"]
    assert summary["total"] == 3 and summary["suppressed"] == 1
    assert summary["by_verdict"]["likely_false_positive"] == 1


```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-103 — assert used · `tests/test_member4_agent.py:249` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:249`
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
    assert "### SA-002" in text
    assert "<details>" in text and "SA-001" in text.split("## Likely false positives")[1]
    assert "1 finding(s) (SA-001)" in text
    assert "Approved by:** Reviewer" in text
    summary = json.loads(js.read_text(encoding="utf-8"))["summary"]
    assert summary["total"] == 3 and summary["suppressed"] == 1
    assert summary["by_verdict"]["likely_false_positive"] == 1


def test_report_escapes_html_and_fences_code_context(tmp_path):
    items = [_finding(title="<img src=x onerror=alert(1)>", message="<script>x</script>",
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-104 — assert used · `tests/test_member4_agent.py:250` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:250`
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

````
    assert "<details>" in text and "SA-001" in text.split("## Likely false positives")[1]
    assert "1 finding(s) (SA-001)" in text
    assert "Approved by:** Reviewer" in text
    summary = json.loads(js.read_text(encoding="utf-8"))["summary"]
    assert summary["total"] == 3 and summary["suppressed"] == 1
    assert summary["by_verdict"]["likely_false_positive"] == 1


def test_report_escapes_html_and_fences_code_context(tmp_path):
    items = [_finding(title="<img src=x onerror=alert(1)>", message="<script>x</script>",
                      context="x = '''```'''\n<b>code</b>")]
````

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-105 — assert used · `tests/test_member4_agent.py:258` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:258`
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

`````
def test_report_escapes_html_and_fences_code_context(tmp_path):
    items = [_finding(title="<img src=x onerror=alert(1)>", message="<script>x</script>",
                      context="x = '''```'''\n<b>code</b>")]
    md, _ = write_reports(items, [], tmp_path / "security_reports", tmp_path)
    text = md.read_text(encoding="utf-8")
    assert "<img" not in text and "<script>" not in text
    assert "&lt;img src=x" in text
    assert "````" in text  # fence is longer than the backticks inside the code


def test_report_lists_scanner_status_and_review_window(tmp_path):
`````

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-106 — assert used · `tests/test_member4_agent.py:259` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:259`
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

`````
    items = [_finding(title="<img src=x onerror=alert(1)>", message="<script>x</script>",
                      context="x = '''```'''\n<b>code</b>")]
    md, _ = write_reports(items, [], tmp_path / "security_reports", tmp_path)
    text = md.read_text(encoding="utf-8")
    assert "<img" not in text and "<script>" not in text
    assert "&lt;img src=x" in text
    assert "````" in text  # fence is longer than the backticks inside the code


def test_report_lists_scanner_status_and_review_window(tmp_path):
    md, js = write_reports(
`````

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-107 — assert used · `tests/test_member4_agent.py:260` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:260`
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

`````
                      context="x = '''```'''\n<b>code</b>")]
    md, _ = write_reports(items, [], tmp_path / "security_reports", tmp_path)
    text = md.read_text(encoding="utf-8")
    assert "<img" not in text and "<script>" not in text
    assert "&lt;img src=x" in text
    assert "````" in text  # fence is longer than the backticks inside the code


def test_report_lists_scanner_status_and_review_window(tmp_path):
    md, js = write_reports(
        [], [{"tool": "pip-audit", "target": "requirements.txt", "reason": "tool missing"}],
`````

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-108 — assert used · `tests/test_member4_agent.py:270` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:270`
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
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-109 — assert used · `tests/test_member4_agent.py:271` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:271`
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

```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-110 — assert used · `tests/test_member4_agent.py:272` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:272`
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
        scanner_statuses=[{"name": "bandit", "status": "failed", "message": "timeout"}],
        meta={"base": "aaa", "head": "bbb"})
    text = md.read_text(encoding="utf-8")
    assert "## Scanner status" in text and "| bandit | failed | timeout |" in text
    assert "`aaa` → `bbb`" in text
    assert "Not scanned" in text and "tool missing" in text
    data = json.loads(js.read_text(encoding="utf-8"))
    assert data["scanner_statuses"][0]["status"] == "failed"
    assert data["meta"]["head"] == "bbb"


```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-111 — assert used · `tests/test_member4_agent.py:274` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:274`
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
    text = md.read_text(encoding="utf-8")
    assert "## Scanner status" in text and "| bandit | failed | timeout |" in text
    assert "`aaa` → `bbb`" in text
    assert "Not scanned" in text and "tool missing" in text
    data = json.loads(js.read_text(encoding="utf-8"))
    assert data["scanner_statuses"][0]["status"] == "failed"
    assert data["meta"]["head"] == "bbb"


def test_rule_scope_requires_explicit_confirmation(tmp_path, capsys):
    from security_agent.m4_cli import main
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-112 — assert used · `tests/test_member4_agent.py:275` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:275`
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
    assert "## Scanner status" in text and "| bandit | failed | timeout |" in text
    assert "`aaa` → `bbb`" in text
    assert "Not scanned" in text and "tool missing" in text
    data = json.loads(js.read_text(encoding="utf-8"))
    assert data["scanner_statuses"][0]["status"] == "failed"
    assert data["meta"]["head"] == "bbb"


def test_rule_scope_requires_explicit_confirmation(tmp_path, capsys):
    from security_agent.m4_cli import main
    repo = tmp_path / "repo"
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-113 — assert used · `tests/test_member4_agent.py:288` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:288`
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

```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-114 — assert used · `tests/test_member4_agent.py:289` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:289`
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
    inter.write_text(json.dumps({"findings": [{"id": "SA-001", "rule_id": "B101",
                                               "file": "t.py", "snippet": "assert x"}]}), encoding="utf-8")
    args = ["approve-fp", "--input", str(inter), "--finding-id", "SA-001", "--approved-by", "R",
            "--scope", "rule", "--reason", "tests only", "--repo", str(repo)]
    assert main(args) == 2
    assert "--confirm-rule-scope" in capsys.readouterr().err
    assert not (repo / "security_agent" / "false_positives.json").exists()
    assert main(args + ["--confirm-rule-scope"]) == 0
    assert json.loads((repo / "security_agent" / "false_positives.json").read_text())[0]["scope"] == "rule"


```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-115 — assert used · `tests/test_member4_agent.py:290` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:290`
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
                                               "file": "t.py", "snippet": "assert x"}]}), encoding="utf-8")
    args = ["approve-fp", "--input", str(inter), "--finding-id", "SA-001", "--approved-by", "R",
            "--scope", "rule", "--reason", "tests only", "--repo", str(repo)]
    assert main(args) == 2
    assert "--confirm-rule-scope" in capsys.readouterr().err
    assert not (repo / "security_agent" / "false_positives.json").exists()
    assert main(args + ["--confirm-rule-scope"]) == 0
    assert json.loads((repo / "security_agent" / "false_positives.json").read_text())[0]["scope"] == "rule"


def test_unapproved_or_incomplete_records_never_suppress():
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-116 — assert used · `tests/test_member4_agent.py:291` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:291`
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
    args = ["approve-fp", "--input", str(inter), "--finding-id", "SA-001", "--approved-by", "R",
            "--scope", "rule", "--reason", "tests only", "--repo", str(repo)]
    assert main(args) == 2
    assert "--confirm-rule-scope" in capsys.readouterr().err
    assert not (repo / "security_agent" / "false_positives.json").exists()
    assert main(args + ["--confirm-rule-scope"]) == 0
    assert json.loads((repo / "security_agent" / "false_positives.json").read_text())[0]["scope"] == "rule"


def test_unapproved_or_incomplete_records_never_suppress():
    finding = {"rule_id": "B608", "file": "app.py", "snippet": "q"}
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-117 — assert used · `tests/test_member4_agent.py:292` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:292`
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
            "--scope", "rule", "--reason", "tests only", "--repo", str(repo)]
    assert main(args) == 2
    assert "--confirm-rule-scope" in capsys.readouterr().err
    assert not (repo / "security_agent" / "false_positives.json").exists()
    assert main(args + ["--confirm-rule-scope"]) == 0
    assert json.loads((repo / "security_agent" / "false_positives.json").read_text())[0]["scope"] == "rule"


def test_unapproved_or_incomplete_records_never_suppress():
    finding = {"rule_id": "B608", "file": "app.py", "snippet": "q"}
    for bad in ({"approved_by": "", "reason": "x"}, {"approved_by": "A", "reason": ""},
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-118 — assert used · `tests/test_member4_agent.py:302` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:302`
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
    for bad in ({"approved_by": "", "reason": "x"}, {"approved_by": "A", "reason": ""},
                {"approved_by": "A", "reason": "x", "date": "not-a-date"},
                {"approved_by": "A", "reason": "x", "scope": "everywhere"}):
        record = {"scope": "file", "rule_id": "B608", "file": "app.py", "fingerprint": fingerprint(finding),
                  "reason": "ok", "approved_by": "A", "date": "2026-01-01", **bad}
        assert match_approved_fp(finding, [record]) is None


def test_file_scoped_approval_does_not_match_other_file_or_changed_code():
    finding = {"rule_id": "B608", "file": "app.py", "snippet": "q = 1"}
    rec = {"scope": "file", "rule_id": "B608", "file": "app.py", "fingerprint": fingerprint(finding),
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-119 — assert used · `tests/test_member4_agent.py:309` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:309`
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

def test_file_scoped_approval_does_not_match_other_file_or_changed_code():
    finding = {"rule_id": "B608", "file": "app.py", "snippet": "q = 1"}
    rec = {"scope": "file", "rule_id": "B608", "file": "app.py", "fingerprint": fingerprint(finding),
           "reason": "safe", "approved_by": "R", "date": "2026-01-01"}
    assert match_approved_fp(finding, [rec]) == rec
    assert match_approved_fp({**finding, "file": "other.py"}, [rec]) is None
    assert match_approved_fp({**finding, "snippet": "q = 2"}, [rec]) is None


def test_pipeline_does_not_modify_source_files(tmp_path, monkeypatch):
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-120 — assert used · `tests/test_member4_agent.py:310` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:310`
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
def test_file_scoped_approval_does_not_match_other_file_or_changed_code():
    finding = {"rule_id": "B608", "file": "app.py", "snippet": "q = 1"}
    rec = {"scope": "file", "rule_id": "B608", "file": "app.py", "fingerprint": fingerprint(finding),
           "reason": "safe", "approved_by": "R", "date": "2026-01-01"}
    assert match_approved_fp(finding, [rec]) == rec
    assert match_approved_fp({**finding, "file": "other.py"}, [rec]) is None
    assert match_approved_fp({**finding, "snippet": "q = 2"}, [rec]) is None


def test_pipeline_does_not_modify_source_files(tmp_path, monkeypatch):
    import hashlib
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-121 — assert used · `tests/test_member4_agent.py:311` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:311`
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
    finding = {"rule_id": "B608", "file": "app.py", "snippet": "q = 1"}
    rec = {"scope": "file", "rule_id": "B608", "file": "app.py", "fingerprint": fingerprint(finding),
           "reason": "safe", "approved_by": "R", "date": "2026-01-01"}
    assert match_approved_fp(finding, [rec]) == rec
    assert match_approved_fp({**finding, "file": "other.py"}, [rec]) is None
    assert match_approved_fp({**finding, "snippet": "q = 2"}, [rec]) is None


def test_pipeline_does_not_modify_source_files(tmp_path, monkeypatch):
    import hashlib
    import subprocess
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-126 — assert used · `tests/test_member4_agent.py:334` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:334`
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
    (repo / "app.py").write_text("value = 1\nvalue2 = 2\n", encoding="utf-8")
    git("commit", "-qam", "change")
    before = hashlib.sha256((repo / "app.py").read_bytes()).hexdigest()
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()
    monkeypatch.setattr(bandit_module, "tool_command", lambda *a: None)
    assert main(["pipeline", "--base", base, "--head", "HEAD", "--repo", str(repo)]) == 0
    assert hashlib.sha256((repo / "app.py").read_bytes()).hexdigest() == before
    assert subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip() == head
    assert subprocess.check_output(["git", "status", "--porcelain"], cwd=repo, text=True).split() == ["??", "security_reports/"]


```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-127 — assert used · `tests/test_member4_agent.py:335` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:335`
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
    git("commit", "-qam", "change")
    before = hashlib.sha256((repo / "app.py").read_bytes()).hexdigest()
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()
    monkeypatch.setattr(bandit_module, "tool_command", lambda *a: None)
    assert main(["pipeline", "--base", base, "--head", "HEAD", "--repo", str(repo)]) == 0
    assert hashlib.sha256((repo / "app.py").read_bytes()).hexdigest() == before
    assert subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip() == head
    assert subprocess.check_output(["git", "status", "--porcelain"], cwd=repo, text=True).split() == ["??", "security_reports/"]


def test_pipeline_rejects_output_directory_outside_security_reports(tmp_path, capsys):
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-128 — assert used · `tests/test_member4_agent.py:336` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:336`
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
    before = hashlib.sha256((repo / "app.py").read_bytes()).hexdigest()
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()
    monkeypatch.setattr(bandit_module, "tool_command", lambda *a: None)
    assert main(["pipeline", "--base", base, "--head", "HEAD", "--repo", str(repo)]) == 0
    assert hashlib.sha256((repo / "app.py").read_bytes()).hexdigest() == before
    assert subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip() == head
    assert subprocess.check_output(["git", "status", "--porcelain"], cwd=repo, text=True).split() == ["??", "security_reports/"]


def test_pipeline_rejects_output_directory_outside_security_reports(tmp_path, capsys):
    from security_agent.m4_cli import main
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-130 — assert used · `tests/test_member4_agent.py:337` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:337`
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
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()
    monkeypatch.setattr(bandit_module, "tool_command", lambda *a: None)
    assert main(["pipeline", "--base", base, "--head", "HEAD", "--repo", str(repo)]) == 0
    assert hashlib.sha256((repo / "app.py").read_bytes()).hexdigest() == before
    assert subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip() == head
    assert subprocess.check_output(["git", "status", "--porcelain"], cwd=repo, text=True).split() == ["??", "security_reports/"]


def test_pipeline_rejects_output_directory_outside_security_reports(tmp_path, capsys):
    from security_agent.m4_cli import main
    code = main(["pipeline", "--base", "HEAD", "--head", "HEAD", "--repo", str(tmp_path), "--out", str(tmp_path / "x")])
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-132 — assert used · `tests/test_member4_agent.py:343` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:343`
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


def test_pipeline_rejects_output_directory_outside_security_reports(tmp_path, capsys):
    from security_agent.m4_cli import main
    code = main(["pipeline", "--base", "HEAD", "--head", "HEAD", "--repo", str(tmp_path), "--out", str(tmp_path / "x")])
    assert code == 2


def test_report_groups_likely_false_positives_by_file_and_rule(tmp_path):
    items = [_finding(id=f"SA-{n:03d}", verdict="likely_false_positive", severity="low", file="tests/t.py",
                      rule_id="B101", line_start=n, line_end=n) for n in range(1, 4)]
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-133 — assert used · `tests/test_member4_agent.py:351` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:351`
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
def test_report_groups_likely_false_positives_by_file_and_rule(tmp_path):
    items = [_finding(id=f"SA-{n:03d}", verdict="likely_false_positive", severity="low", file="tests/t.py",
                      rule_id="B101", line_start=n, line_end=n) for n in range(1, 4)]
    md, _ = write_reports(items, [], tmp_path / "security_reports", tmp_path)
    section = md.read_text(encoding="utf-8").split("## Likely false positives")[1]
    assert section.count("tests/t.py</code> · B101 · 3 finding(s) (SA-001, SA-002, SA-003)") == 1


def test_plain_word_under_secret_named_key_is_not_called_actionable(tmp_path):
    _source(tmp_path, "levels.py", 'BASE = {\n    "secret_level": "medium",\n}\n')
    result = validate_finding({"file": "levels.py", "line_start": 1, "line_end": 3, "rule_id": "B105"}, tmp_path)
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-134 — assert used · `tests/test_member4_agent.py:357` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:357`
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


def test_plain_word_under_secret_named_key_is_not_called_actionable(tmp_path):
    _source(tmp_path, "levels.py", 'BASE = {\n    "secret_level": "medium",\n}\n')
    result = validate_finding({"file": "levels.py", "line_start": 1, "line_end": 3, "rule_id": "B105"}, tmp_path)
    assert result["verdict"] == "needs_review"


def test_mixed_case_literal_password_is_actionable(tmp_path):
    _source(tmp_path, "cfg.py", 'admin_password = "Winter2026"\n')
    result = validate_finding({"file": "cfg.py", "line_start": 1, "line_end": 1, "rule_id": "B105"}, tmp_path)
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-135 — assert used · `tests/test_member4_agent.py:363` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:363`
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


def test_mixed_case_literal_password_is_actionable(tmp_path):
    _source(tmp_path, "cfg.py", 'admin_password = "Winter2026"\n')
    result = validate_finding({"file": "cfg.py", "line_start": 1, "line_end": 1, "rule_id": "B105"}, tmp_path)
    assert result["verdict"] == "actionable"


# ---------------------------------------------------------------------------
# Regression tests: a safe call near an unsafe one must not hide the unsafe finding.
# The verdict is decided from the lines the scanner reported, not from the whole window.
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-136 — assert used · `tests/test_member4_agent.py:402` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:402`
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
'''


def test_unsafe_yaml_load_next_to_safe_load_is_actionable(tmp_path):
    result = _verdict(tmp_path, YAML_SAFE_THEN_UNSAFE, 7, "B506")
    assert result["verdict"] == "actionable"
    assert "safe_load call nearby does not make this call safe" in result["reasoning"]


def test_unsafe_yaml_load_before_safe_load_is_actionable(tmp_path):
    assert _verdict(tmp_path, YAML_UNSAFE_THEN_SAFE, 4, "B506")["verdict"] == "actionable"
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-137 — assert used · `tests/test_member4_agent.py:403` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:403`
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


def test_unsafe_yaml_load_next_to_safe_load_is_actionable(tmp_path):
    result = _verdict(tmp_path, YAML_SAFE_THEN_UNSAFE, 7, "B506")
    assert result["verdict"] == "actionable"
    assert "safe_load call nearby does not make this call safe" in result["reasoning"]


def test_unsafe_yaml_load_before_safe_load_is_actionable(tmp_path):
    assert _verdict(tmp_path, YAML_UNSAFE_THEN_SAFE, 4, "B506")["verdict"] == "actionable"

```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-138 — assert used · `tests/test_member4_agent.py:407` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:407`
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
    assert result["verdict"] == "actionable"
    assert "safe_load call nearby does not make this call safe" in result["reasoning"]


def test_unsafe_yaml_load_before_safe_load_is_actionable(tmp_path):
    assert _verdict(tmp_path, YAML_UNSAFE_THEN_SAFE, 4, "B506")["verdict"] == "actionable"


def test_safe_yaml_call_is_still_a_false_positive(tmp_path):
    assert _verdict(tmp_path, YAML_SAFE_THEN_UNSAFE, 4, "B506")["verdict"] == "likely_false_positive"
    assert _verdict(tmp_path, YAML_UNSAFE_THEN_SAFE, 7, "B506")["verdict"] == "likely_false_positive"
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-139 — assert used · `tests/test_member4_agent.py:411` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:411`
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
def test_unsafe_yaml_load_before_safe_load_is_actionable(tmp_path):
    assert _verdict(tmp_path, YAML_UNSAFE_THEN_SAFE, 4, "B506")["verdict"] == "actionable"


def test_safe_yaml_call_is_still_a_false_positive(tmp_path):
    assert _verdict(tmp_path, YAML_SAFE_THEN_UNSAFE, 4, "B506")["verdict"] == "likely_false_positive"
    assert _verdict(tmp_path, YAML_UNSAFE_THEN_SAFE, 7, "B506")["verdict"] == "likely_false_positive"


@pytest.mark.parametrize("call,expected", [
    ("yaml.load(data, Loader=yaml.SafeLoader)", "likely_false_positive"),
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-140 — assert used · `tests/test_member4_agent.py:412` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:412`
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
    assert _verdict(tmp_path, YAML_UNSAFE_THEN_SAFE, 4, "B506")["verdict"] == "actionable"


def test_safe_yaml_call_is_still_a_false_positive(tmp_path):
    assert _verdict(tmp_path, YAML_SAFE_THEN_UNSAFE, 4, "B506")["verdict"] == "likely_false_positive"
    assert _verdict(tmp_path, YAML_UNSAFE_THEN_SAFE, 7, "B506")["verdict"] == "likely_false_positive"


@pytest.mark.parametrize("call,expected", [
    ("yaml.load(data, Loader=yaml.SafeLoader)", "likely_false_positive"),
    ("yaml.load(data, yaml.SafeLoader)", "likely_false_positive"),
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-141 — assert used · `tests/test_member4_agent.py:427` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:427`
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
    ("yaml.load_all(data)", "actionable"),
    ("yaml.safe_load(data)", "likely_false_positive"),
])
def test_yaml_loader_argument_decides_the_verdict(tmp_path, call, expected):
    code = f"import yaml\n\ndef f(data):\n    return {call}\n"
    assert _verdict(tmp_path, code, 4, "B506")["verdict"] == expected


def test_unsafe_yaml_load_on_the_same_line_as_safe_load_is_actionable(tmp_path):
    code = "import yaml\na, b = yaml.safe_load(x), yaml.load(y)\n"
    assert _verdict(tmp_path, code, 2, "B506")["verdict"] == "actionable"
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-142 — assert used · `tests/test_member4_agent.py:432` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:432`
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
    assert _verdict(tmp_path, code, 4, "B506")["verdict"] == expected


def test_unsafe_yaml_load_on_the_same_line_as_safe_load_is_actionable(tmp_path):
    code = "import yaml\na, b = yaml.safe_load(x), yaml.load(y)\n"
    assert _verdict(tmp_path, code, 2, "B506")["verdict"] == "actionable"


def test_yaml_mentioned_only_in_a_comment_is_not_treated_as_a_call(tmp_path):
    code = "import yaml\n# never use yaml.load(data) here\nvalue = parse(data)\n"
    assert _verdict(tmp_path, code, 3, "B506")["verdict"] == "needs_review"
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-143 — assert used · `tests/test_member4_agent.py:437` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:437`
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
    assert _verdict(tmp_path, code, 2, "B506")["verdict"] == "actionable"


def test_yaml_mentioned_only_in_a_comment_is_not_treated_as_a_call(tmp_path):
    code = "import yaml\n# never use yaml.load(data) here\nvalue = parse(data)\n"
    assert _verdict(tmp_path, code, 3, "B506")["verdict"] == "needs_review"


EVAL_LITERAL_THEN_UNSAFE = '''import ast

def parse_number(text):
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-144 — assert used · `tests/test_member4_agent.py:461` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:461`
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
'''


def test_unsafe_eval_next_to_literal_eval_is_actionable(tmp_path):
    result = _verdict(tmp_path, EVAL_LITERAL_THEN_UNSAFE, 7, "B307")
    assert result["verdict"] == "actionable"
    assert _verdict(tmp_path, EVAL_UNSAFE_THEN_LITERAL, 4, "B307")["verdict"] == "actionable"


def test_literal_eval_alone_is_still_a_false_positive(tmp_path):
    assert _verdict(tmp_path, EVAL_LITERAL_THEN_UNSAFE, 4, "B307")["verdict"] == "likely_false_positive"
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-145 — assert used · `tests/test_member4_agent.py:462` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:462`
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


def test_unsafe_eval_next_to_literal_eval_is_actionable(tmp_path):
    result = _verdict(tmp_path, EVAL_LITERAL_THEN_UNSAFE, 7, "B307")
    assert result["verdict"] == "actionable"
    assert _verdict(tmp_path, EVAL_UNSAFE_THEN_LITERAL, 4, "B307")["verdict"] == "actionable"


def test_literal_eval_alone_is_still_a_false_positive(tmp_path):
    assert _verdict(tmp_path, EVAL_LITERAL_THEN_UNSAFE, 4, "B307")["verdict"] == "likely_false_positive"
    assert _verdict(tmp_path, EVAL_UNSAFE_THEN_LITERAL, 7, "B307")["verdict"] == "likely_false_positive"
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-146 — assert used · `tests/test_member4_agent.py:466` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:466`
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
    assert result["verdict"] == "actionable"
    assert _verdict(tmp_path, EVAL_UNSAFE_THEN_LITERAL, 4, "B307")["verdict"] == "actionable"


def test_literal_eval_alone_is_still_a_false_positive(tmp_path):
    assert _verdict(tmp_path, EVAL_LITERAL_THEN_UNSAFE, 4, "B307")["verdict"] == "likely_false_positive"
    assert _verdict(tmp_path, EVAL_UNSAFE_THEN_LITERAL, 7, "B307")["verdict"] == "likely_false_positive"


def test_eval_and_literal_eval_on_the_same_line_is_actionable(tmp_path):
    code = "import ast\nx, y = ast.literal_eval(a), eval(b)\n"
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-147 — assert used · `tests/test_member4_agent.py:467` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:467`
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
    assert _verdict(tmp_path, EVAL_UNSAFE_THEN_LITERAL, 4, "B307")["verdict"] == "actionable"


def test_literal_eval_alone_is_still_a_false_positive(tmp_path):
    assert _verdict(tmp_path, EVAL_LITERAL_THEN_UNSAFE, 4, "B307")["verdict"] == "likely_false_positive"
    assert _verdict(tmp_path, EVAL_UNSAFE_THEN_LITERAL, 7, "B307")["verdict"] == "likely_false_positive"


def test_eval_and_literal_eval_on_the_same_line_is_actionable(tmp_path):
    code = "import ast\nx, y = ast.literal_eval(a), eval(b)\n"
    result = _verdict(tmp_path, code, 2, "B307")
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-148 — assert used · `tests/test_member4_agent.py:473` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:473`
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


def test_eval_and_literal_eval_on_the_same_line_is_actionable(tmp_path):
    code = "import ast\nx, y = ast.literal_eval(a), eval(b)\n"
    result = _verdict(tmp_path, code, 2, "B307")
    assert result["verdict"] == "actionable"
    assert "does not make the eval() call safe" in result["reasoning"]


def test_eval_in_a_comment_or_a_method_named_eval_is_not_an_unsafe_call(tmp_path):
    assert _verdict(tmp_path, "import ast\n# eval(x) is dangerous\nv = ast.literal_eval(s)\n", 2, "B307")["verdict"] == "needs_review"
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-149 — assert used · `tests/test_member4_agent.py:474` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:474`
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

def test_eval_and_literal_eval_on_the_same_line_is_actionable(tmp_path):
    code = "import ast\nx, y = ast.literal_eval(a), eval(b)\n"
    result = _verdict(tmp_path, code, 2, "B307")
    assert result["verdict"] == "actionable"
    assert "does not make the eval() call safe" in result["reasoning"]


def test_eval_in_a_comment_or_a_method_named_eval_is_not_an_unsafe_call(tmp_path):
    assert _verdict(tmp_path, "import ast\n# eval(x) is dangerous\nv = ast.literal_eval(s)\n", 2, "B307")["verdict"] == "needs_review"
    assert _verdict(tmp_path, "model.eval()\n", 1, "B307")["verdict"] == "needs_review"
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-150 — assert used · `tests/test_member4_agent.py:478` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:478`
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
    assert result["verdict"] == "actionable"
    assert "does not make the eval() call safe" in result["reasoning"]


def test_eval_in_a_comment_or_a_method_named_eval_is_not_an_unsafe_call(tmp_path):
    assert _verdict(tmp_path, "import ast\n# eval(x) is dangerous\nv = ast.literal_eval(s)\n", 2, "B307")["verdict"] == "needs_review"
    assert _verdict(tmp_path, "model.eval()\n", 1, "B307")["verdict"] == "needs_review"


def test_multiline_eval_span_is_checked_through_line_end(tmp_path):
    code = "import ast\nresult = ast.literal_eval(\n    text) + eval(\n    expr)\n"
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-151 — assert used · `tests/test_member4_agent.py:479` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:479`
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
    assert "does not make the eval() call safe" in result["reasoning"]


def test_eval_in_a_comment_or_a_method_named_eval_is_not_an_unsafe_call(tmp_path):
    assert _verdict(tmp_path, "import ast\n# eval(x) is dangerous\nv = ast.literal_eval(s)\n", 2, "B307")["verdict"] == "needs_review"
    assert _verdict(tmp_path, "model.eval()\n", 1, "B307")["verdict"] == "needs_review"


def test_multiline_eval_span_is_checked_through_line_end(tmp_path):
    code = "import ast\nresult = ast.literal_eval(\n    text) + eval(\n    expr)\n"
    assert _verdict(tmp_path, code, 2, "B307", line_end=4)["verdict"] == "actionable"
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-152 — assert used · `tests/test_member4_agent.py:484` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:484`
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
    assert _verdict(tmp_path, "model.eval()\n", 1, "B307")["verdict"] == "needs_review"


def test_multiline_eval_span_is_checked_through_line_end(tmp_path):
    code = "import ast\nresult = ast.literal_eval(\n    text) + eval(\n    expr)\n"
    assert _verdict(tmp_path, code, 2, "B307", line_end=4)["verdict"] == "actionable"


# Same root cause in two other classes: a safe call nearby must not clear an unsafe flagged line.

def test_dynamic_sql_next_to_a_parameterized_query_is_not_a_false_positive(tmp_path):
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-153 — assert used · `tests/test_member4_agent.py:500` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:500`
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
def search():
    q = request.args.get("q")
    sql = f"SELECT * FROM users WHERE name = '{q}'"
    return db.execute(sql)
'''
    assert _verdict(tmp_path, code, 8, "B608")["verdict"] == "actionable"
    assert _verdict(tmp_path, code, 4, "B608")["verdict"] == "likely_false_positive"


def test_percent_formatted_sql_is_detected_as_dynamic(tmp_path):
    code = '''from flask import request
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-154 — assert used · `tests/test_member4_agent.py:501` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:501`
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
    q = request.args.get("q")
    sql = f"SELECT * FROM users WHERE name = '{q}'"
    return db.execute(sql)
'''
    assert _verdict(tmp_path, code, 8, "B608")["verdict"] == "actionable"
    assert _verdict(tmp_path, code, 4, "B608")["verdict"] == "likely_false_positive"


def test_percent_formatted_sql_is_detected_as_dynamic(tmp_path):
    code = '''from flask import request

```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-155 — assert used · `tests/test_member4_agent.py:512` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:512`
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
def find():
    name = request.args.get("name")
    sql = "SELECT * FROM users WHERE name = '%s'" % name
    return db.execute(sql)
'''
    assert _verdict(tmp_path, code, 5, "B608")["verdict"] == "actionable"


def test_shell_command_next_to_a_list_form_command_is_not_a_false_positive(tmp_path):
    code = '''import subprocess
from flask import request
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-156 — assert used · `tests/test_member4_agent.py:526` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:526`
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

def ping():
    host = request.args.get("host")
    return subprocess.run("ping " + host, shell=True)
'''
    assert _verdict(tmp_path, code, 9, "B602")["verdict"] == "actionable"
    assert _verdict(tmp_path, code, 5, "B603")["verdict"] == "likely_false_positive"


# --- SQL / shell=True built from a function parameter ------------------------------------------

```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-157 — assert used · `tests/test_member4_agent.py:527` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:527`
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
def ping():
    host = request.args.get("host")
    return subprocess.run("ping " + host, shell=True)
'''
    assert _verdict(tmp_path, code, 9, "B602")["verdict"] == "actionable"
    assert _verdict(tmp_path, code, 5, "B603")["verdict"] == "likely_false_positive"


# --- SQL / shell=True built from a function parameter ------------------------------------------

import pytest
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-158 — assert used · `tests/test_member4_agent.py:543` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:543`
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
    'def f(u):\n    c.execute("SELECT * FROM t WHERE n=" + u)\n',
    'def f(u):\n    c.execute("SELECT * FROM t WHERE n={}".format(u))\n',
])
def test_sql_built_from_a_function_parameter_is_actionable(tmp_path, code):
    result = _verdict(tmp_path, code, 2, "B608")
    assert result["verdict"] == "actionable"
    assert "function parameter" in result["reasoning"]


@pytest.mark.parametrize("code,line", [
    ('def f(u):\n    k = 5\n    c.execute("SELECT * FROM t WHERE n=%d" % k)\n', 3),
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-159 — assert used · `tests/test_member4_agent.py:544` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:544`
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
    'def f(u):\n    c.execute("SELECT * FROM t WHERE n={}".format(u))\n',
])
def test_sql_built_from_a_function_parameter_is_actionable(tmp_path, code):
    result = _verdict(tmp_path, code, 2, "B608")
    assert result["verdict"] == "actionable"
    assert "function parameter" in result["reasoning"]


@pytest.mark.parametrize("code,line", [
    ('def f(u):\n    k = 5\n    c.execute("SELECT * FROM t WHERE n=%d" % k)\n', 3),
    ('def f(name):\n    x = 1\n    c.execute("SELECT * FROM t WHERE name=%d" % x)\n', 3),  # name only inside the literal
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-160 — assert used · `tests/test_member4_agent.py:553` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:553`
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
    ('def f(u):\n    k = 5\n    c.execute("SELECT * FROM t WHERE n=%d" % k)\n', 3),
    ('def f(name):\n    x = 1\n    c.execute("SELECT * FROM t WHERE name=%d" % x)\n', 3),  # name only inside the literal
    ('T = "a"\nc.execute("SELECT * FROM " + T)\n', 2),
])
def test_sql_not_tied_to_a_parameter_stays_needs_review(tmp_path, code, line):
    assert _verdict(tmp_path, code, line, "B608")["verdict"] == "needs_review"


def test_parameterized_sql_with_a_function_parameter_is_still_a_false_positive(tmp_path):
    code = 'def f(u):\n    c.execute("SELECT * FROM t WHERE n=?", (u,))\n'
    assert _verdict(tmp_path, code, 2, "B608")["verdict"] == "likely_false_positive"
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-161 — assert used · `tests/test_member4_agent.py:558` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:558`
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
    assert _verdict(tmp_path, code, line, "B608")["verdict"] == "needs_review"


def test_parameterized_sql_with_a_function_parameter_is_still_a_false_positive(tmp_path):
    code = 'def f(u):\n    c.execute("SELECT * FROM t WHERE n=?", (u,))\n'
    assert _verdict(tmp_path, code, 2, "B608")["verdict"] == "likely_false_positive"


@pytest.mark.parametrize("call", ['"ls " + u', 'f"ls {u}"'])
def test_shell_true_command_built_from_a_function_parameter_is_actionable(tmp_path, call):
    code = f"import subprocess\ndef f(u):\n    subprocess.call({call}, shell=True)\n"
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-162 — assert used · `tests/test_member4_agent.py:565` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:565`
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

@pytest.mark.parametrize("call", ['"ls " + u', 'f"ls {u}"'])
def test_shell_true_command_built_from_a_function_parameter_is_actionable(tmp_path, call):
    code = f"import subprocess\ndef f(u):\n    subprocess.call({call}, shell=True)\n"
    result = _verdict(tmp_path, code, 3, "B602")
    assert result["verdict"] == "actionable"
    assert "function parameter" in result["reasoning"]


@pytest.mark.parametrize("code,rule,expected", [
    ('import subprocess\ndef f(u):\n    subprocess.call("ls -l", shell=True)\n', "B602", "needs_review"),
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-163 — assert used · `tests/test_member4_agent.py:566` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:566`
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
@pytest.mark.parametrize("call", ['"ls " + u', 'f"ls {u}"'])
def test_shell_true_command_built_from_a_function_parameter_is_actionable(tmp_path, call):
    code = f"import subprocess\ndef f(u):\n    subprocess.call({call}, shell=True)\n"
    result = _verdict(tmp_path, code, 3, "B602")
    assert result["verdict"] == "actionable"
    assert "function parameter" in result["reasoning"]


@pytest.mark.parametrize("code,rule,expected", [
    ('import subprocess\ndef f(u):\n    subprocess.call("ls -l", shell=True)\n', "B602", "needs_review"),
    ('import subprocess\ndef f(u):\n    d = "x"\n    subprocess.call("ls " + d, shell=True)\n', "B602", "needs_review"),
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-164 — assert used · `tests/test_member4_agent.py:577` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:577`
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
    ('import subprocess\ndef f(u):\n    subprocess.call(["ls", u], shell=True)\n', "B602", "needs_review"),
    ('import subprocess\ndef f(u):\n    subprocess.call(["ls", u])\n', "B603", "likely_false_positive"),
])
def test_shell_findings_without_parameter_evidence_are_not_promoted(tmp_path, code, rule, expected):
    line = len(code.splitlines())
    assert _verdict(tmp_path, code, line, rule)["verdict"] == expected


# --- remediation text follows the rule, not a misleading CWE -----------------------------------

def test_eval_rule_with_cwe_78_gets_eval_remediation_not_shell_text():
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-165 — assert used · `tests/test_member4_agent.py:586` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:586`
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
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-166 — assert used · `tests/test_member4_agent.py:588` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:588`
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
    from security_agent.classify import classify
    finding = {"rule_id": "B307", "cwe": "CWE-78", "verdict": "actionable", "severity": "high",
               "confidence": "high", "sources": ["bandit"], "tool": "bandit", "evidence": "x"}
    assert classify(finding) == "unsafe_eval"
    from security_agent.finalize import REMEDIATION
    assert "shell=True" not in REMEDIATION["unsafe_eval"]
    assert classify({"rule_id": "B201", "cwe": "CWE-94"}) == "debug_enabled"
    assert classify({"rule_id": "B602", "cwe": "CWE-78"}) == "command_injection"
    assert classify({"rule_id": "PYSEC-2023-62", "cwe": "CWE-1395"}) == "dependency_vulnerability"
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-167 — assert used · `tests/test_member4_agent.py:589` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:589`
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
    finding = {"rule_id": "B307", "cwe": "CWE-78", "verdict": "actionable", "severity": "high",
               "confidence": "high", "sources": ["bandit"], "tool": "bandit", "evidence": "x"}
    assert classify(finding) == "unsafe_eval"
    from security_agent.finalize import REMEDIATION
    assert "shell=True" not in REMEDIATION["unsafe_eval"]
    assert classify({"rule_id": "B201", "cwe": "CWE-94"}) == "debug_enabled"
    assert classify({"rule_id": "B602", "cwe": "CWE-78"}) == "command_injection"
    assert classify({"rule_id": "PYSEC-2023-62", "cwe": "CWE-1395"}) == "dependency_vulnerability"
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-168 — assert used · `tests/test_member4_agent.py:590` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:590`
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
               "confidence": "high", "sources": ["bandit"], "tool": "bandit", "evidence": "x"}
    assert classify(finding) == "unsafe_eval"
    from security_agent.finalize import REMEDIATION
    assert "shell=True" not in REMEDIATION["unsafe_eval"]
    assert classify({"rule_id": "B201", "cwe": "CWE-94"}) == "debug_enabled"
    assert classify({"rule_id": "B602", "cwe": "CWE-78"}) == "command_injection"
    assert classify({"rule_id": "PYSEC-2023-62", "cwe": "CWE-1395"}) == "dependency_vulnerability"
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-169 — assert used · `tests/test_member4_agent.py:591` · B101</summary>

- **File and lines:** `tests/test_member4_agent.py:591`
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
    assert classify(finding) == "unsafe_eval"
    from security_agent.finalize import REMEDIATION
    assert "shell=True" not in REMEDIATION["unsafe_eval"]
    assert classify({"rule_id": "B201", "cwe": "CWE-94"}) == "debug_enabled"
    assert classify({"rule_id": "B602", "cwe": "CWE-78"}) == "command_injection"
    assert classify({"rule_id": "PYSEC-2023-62", "cwe": "CWE-1395"}) == "dependency_vulnerability"
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

</details>

<details>
<summary><code>tests/test_member4_agent.py</code> · B404 · 2 finding(s) (SA-081, SA-122) · blacklist</summary>

<details>
<summary>SA-081 — blacklist · `tests/test_member4_agent.py:158` · B404</summary>

- **File and lines:** `tests/test_member4_agent.py:158`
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
    assert records[0]["approved_by"] == "Reviewer"
    assert records[0]["fingerprint"]


def test_member4_pipeline_cli_generates_both_final_reports(tmp_path, monkeypatch):
    import subprocess
    import security_agent.scanners.bandit_scanner as bandit_module
    from security_agent.m4_cli import main

    repo = tmp_path / "repo"
    repo.mkdir()
```

**Scanner explanation:** Consider possible security implications associated with the subprocess module.

</details>

<details>
<summary>SA-122 — blacklist · `tests/test_member4_agent.py:316` · B404</summary>

- **File and lines:** `tests/test_member4_agent.py:316`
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
    assert match_approved_fp({**finding, "snippet": "q = 2"}, [rec]) is None


def test_pipeline_does_not_modify_source_files(tmp_path, monkeypatch):
    import hashlib
    import subprocess
    import security_agent.scanners.bandit_scanner as bandit_module
    from security_agent.m4_cli import main

    repo = tmp_path / "repo"
    repo.mkdir()
```

**Scanner explanation:** Consider possible security implications associated with the subprocess module.

</details>

</details>

<details>
<summary><code>tests/test_member4_agent.py</code> · B607 · 7 finding(s) (SA-082, SA-083, SA-123, SA-124, SA-125, SA-129, SA-131) · start process with partial path</summary>

<details>
<summary>SA-082 — start process with partial path · `tests/test_member4_agent.py:165-168` · B607</summary>

- **File and lines:** `tests/test_member4_agent.py:165-168`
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
```

**Scanner explanation:** Starting a process with a partial executable path Also reported by: bandit B603.

</details>

<details>
<summary>SA-083 — start process with partial path · `tests/test_member4_agent.py:173` · B607</summary>

- **File and lines:** `tests/test_member4_agent.py:173`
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
```

**Scanner explanation:** Starting a process with a partial executable path Also reported by: bandit B603.

</details>

<details>
<summary>SA-123 — start process with partial path · `tests/test_member4_agent.py:323-324` · B607</summary>

- **File and lines:** `tests/test_member4_agent.py:323-324`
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
```

**Scanner explanation:** Starting a process with a partial executable path Also reported by: bandit B603.

</details>

<details>
<summary>SA-124 — start process with partial path · `tests/test_member4_agent.py:328` · B607</summary>

- **File and lines:** `tests/test_member4_agent.py:328`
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
```

**Scanner explanation:** Starting a process with a partial executable path Also reported by: bandit B603.

</details>

<details>
<summary>SA-125 — start process with partial path · `tests/test_member4_agent.py:332` · B607</summary>

- **File and lines:** `tests/test_member4_agent.py:332`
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
```

**Scanner explanation:** Starting a process with a partial executable path Also reported by: bandit B603.

</details>

<details>
<summary>SA-129 — start process with partial path · `tests/test_member4_agent.py:336` · B607</summary>

- **File and lines:** `tests/test_member4_agent.py:336`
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
    before = hashlib.sha256((repo / "app.py").read_bytes()).hexdigest()
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()
    monkeypatch.setattr(bandit_module, "tool_command", lambda *a: None)
    assert main(["pipeline", "--base", base, "--head", "HEAD", "--repo", str(repo)]) == 0
    assert hashlib.sha256((repo / "app.py").read_bytes()).hexdigest() == before
    assert subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip() == head
    assert subprocess.check_output(["git", "status", "--porcelain"], cwd=repo, text=True).split() == ["??", "security_reports/"]


def test_pipeline_rejects_output_directory_outside_security_reports(tmp_path, capsys):
    from security_agent.m4_cli import main
```

**Scanner explanation:** Starting a process with a partial executable path Also reported by: bandit B603.

</details>

<details>
<summary>SA-131 — start process with partial path · `tests/test_member4_agent.py:337` · B607</summary>

- **File and lines:** `tests/test_member4_agent.py:337`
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
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()
    monkeypatch.setattr(bandit_module, "tool_command", lambda *a: None)
    assert main(["pipeline", "--base", base, "--head", "HEAD", "--repo", str(repo)]) == 0
    assert hashlib.sha256((repo / "app.py").read_bytes()).hexdigest() == before
    assert subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip() == head
    assert subprocess.check_output(["git", "status", "--porcelain"], cwd=repo, text=True).split() == ["??", "security_reports/"]


def test_pipeline_rejects_output_directory_outside_security_reports(tmp_path, capsys):
    from security_agent.m4_cli import main
    code = main(["pipeline", "--base", "HEAD", "--head", "HEAD", "--repo", str(tmp_path), "--out", str(tmp_path / "x")])
```

**Scanner explanation:** Starting a process with a partial executable path Also reported by: bandit B603.

</details>

</details>

<details>
<summary><code>tests/test_sqli_input_locations.py</code> · B101 · 15 finding(s) (SA-170, SA-171, SA-172, SA-174, SA-175, SA-177, SA-178, SA-179, SA-180, SA-181, SA-182, SA-183, SA-184, SA-185, SA-186) · assert used</summary>

<details>
<summary>SA-170 — assert used · `tests/test_sqli_input_locations.py:28` · B101</summary>

- **File and lines:** `tests/test_sqli_input_locations.py:28`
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

@pytest.mark.parametrize("payload", PAYLOADS)
def test_login_json_body_cannot_authenticate(client, app, payload):
    response = client.post("/login", data=json.dumps({"identity": payload, "password": payload}),
                           content_type="application/json")
    assert response.status_code < 500
    assert client.get("/dashboard").status_code in (301, 302, 401, 403)  # still logged out
    assert _tables_intact(app)


@pytest.mark.parametrize("payload", PAYLOADS)
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-171 — assert used · `tests/test_sqli_input_locations.py:29` · B101</summary>

- **File and lines:** `tests/test_sqli_input_locations.py:29`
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
@pytest.mark.parametrize("payload", PAYLOADS)
def test_login_json_body_cannot_authenticate(client, app, payload):
    response = client.post("/login", data=json.dumps({"identity": payload, "password": payload}),
                           content_type="application/json")
    assert response.status_code < 500
    assert client.get("/dashboard").status_code in (301, 302, 401, 403)  # still logged out
    assert _tables_intact(app)


@pytest.mark.parametrize("payload", PAYLOADS)
def test_login_headers_and_cookies_with_payload_do_not_authenticate_or_crash(client, app, payload):
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-172 — assert used · `tests/test_sqli_input_locations.py:30` · B101</summary>

- **File and lines:** `tests/test_sqli_input_locations.py:30`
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
def test_login_json_body_cannot_authenticate(client, app, payload):
    response = client.post("/login", data=json.dumps({"identity": payload, "password": payload}),
                           content_type="application/json")
    assert response.status_code < 500
    assert client.get("/dashboard").status_code in (301, 302, 401, 403)  # still logged out
    assert _tables_intact(app)


@pytest.mark.parametrize("payload", PAYLOADS)
def test_login_headers_and_cookies_with_payload_do_not_authenticate_or_crash(client, app, payload):
    response = client.post(
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-174 — assert used · `tests/test_sqli_input_locations.py:39` · B101</summary>

- **File and lines:** `tests/test_sqli_input_locations.py:39`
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
def test_login_headers_and_cookies_with_payload_do_not_authenticate_or_crash(client, app, payload):
    response = client.post(
        "/login", data={"identity": "nobody", "password": "wrong"},
        headers={"User-Agent": payload, "X-Forwarded-For": payload, "Referer": payload, "X-Real-IP": payload},
    )
    assert response.status_code < 500
    assert b"Invalid credentials." in client.post("/login", data={"identity": "nobody", "password": "x"},
                                                 follow_redirects=True).data
    client.set_cookie("session", payload)
    assert client.get("/dashboard").status_code in (301, 302, 401, 403)
    assert _tables_intact(app)
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-175 — assert used · `tests/test_sqli_input_locations.py:40-41` · B101</summary>

- **File and lines:** `tests/test_sqli_input_locations.py:40-41`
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
    response = client.post(
        "/login", data={"identity": "nobody", "password": "wrong"},
        headers={"User-Agent": payload, "X-Forwarded-For": payload, "Referer": payload, "X-Real-IP": payload},
    )
    assert response.status_code < 500
    assert b"Invalid credentials." in client.post("/login", data={"identity": "nobody", "password": "x"},
                                                 follow_redirects=True).data
    client.set_cookie("session", payload)
    assert client.get("/dashboard").status_code in (301, 302, 401, 403)
    assert _tables_intact(app)

```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-177 — assert used · `tests/test_sqli_input_locations.py:43` · B101</summary>

- **File and lines:** `tests/test_sqli_input_locations.py:43`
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
    )
    assert response.status_code < 500
    assert b"Invalid credentials." in client.post("/login", data={"identity": "nobody", "password": "x"},
                                                 follow_redirects=True).data
    client.set_cookie("session", payload)
    assert client.get("/dashboard").status_code in (301, 302, 401, 403)
    assert _tables_intact(app)


@pytest.mark.parametrize("payload", PAYLOADS)
def test_payload_in_form_identity_and_password_never_logs_in(client, payload):
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-178 — assert used · `tests/test_sqli_input_locations.py:44` · B101</summary>

- **File and lines:** `tests/test_sqli_input_locations.py:44`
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
    assert response.status_code < 500
    assert b"Invalid credentials." in client.post("/login", data={"identity": "nobody", "password": "x"},
                                                 follow_redirects=True).data
    client.set_cookie("session", payload)
    assert client.get("/dashboard").status_code in (301, 302, 401, 403)
    assert _tables_intact(app)


@pytest.mark.parametrize("payload", PAYLOADS)
def test_payload_in_form_identity_and_password_never_logs_in(client, payload):
    response = client.post("/login", data={"identity": payload, "password": payload}, follow_redirects=True)
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-179 — assert used · `tests/test_sqli_input_locations.py:50` · B101</summary>

- **File and lines:** `tests/test_sqli_input_locations.py:50`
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


@pytest.mark.parametrize("payload", PAYLOADS)
def test_payload_in_form_identity_and_password_never_logs_in(client, payload):
    response = client.post("/login", data={"identity": payload, "password": payload}, follow_redirects=True)
    assert b"Invalid credentials." in response.data
    assert b"Welcome!" not in response.data


@pytest.mark.parametrize("payload", PAYLOADS)
def test_payload_in_profile_email_is_stored_as_data_not_executed(client, app, payload):
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-180 — assert used · `tests/test_sqli_input_locations.py:51` · B101</summary>

- **File and lines:** `tests/test_sqli_input_locations.py:51`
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

@pytest.mark.parametrize("payload", PAYLOADS)
def test_payload_in_form_identity_and_password_never_logs_in(client, payload):
    response = client.post("/login", data={"identity": payload, "password": payload}, follow_redirects=True)
    assert b"Invalid credentials." in response.data
    assert b"Welcome!" not in response.data


@pytest.mark.parametrize("payload", PAYLOADS)
def test_payload_in_profile_email_is_stored_as_data_not_executed(client, app, payload):
    login_as(client, "maya")
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-181 — assert used · `tests/test_sqli_input_locations.py:57` · B101</summary>

- **File and lines:** `tests/test_sqli_input_locations.py:57`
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


@pytest.mark.parametrize("payload", PAYLOADS)
def test_payload_in_profile_email_is_stored_as_data_not_executed(client, app, payload):
    login_as(client, "maya")
    assert client.post("/profile", data={"email": payload}).status_code < 500
    assert _tables_intact(app)
    conn = sqlite3.connect(app.config["DATABASE"])
    try:
        stored = conn.execute("SELECT email FROM users WHERE username='maya'").fetchone()[0]
        others = conn.execute("SELECT COUNT(*) FROM users WHERE email=?", (payload,)).fetchone()[0]
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-182 — assert used · `tests/test_sqli_input_locations.py:58` · B101</summary>

- **File and lines:** `tests/test_sqli_input_locations.py:58`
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

@pytest.mark.parametrize("payload", PAYLOADS)
def test_payload_in_profile_email_is_stored_as_data_not_executed(client, app, payload):
    login_as(client, "maya")
    assert client.post("/profile", data={"email": payload}).status_code < 500
    assert _tables_intact(app)
    conn = sqlite3.connect(app.config["DATABASE"])
    try:
        stored = conn.execute("SELECT email FROM users WHERE username='maya'").fetchone()[0]
        others = conn.execute("SELECT COUNT(*) FROM users WHERE email=?", (payload,)).fetchone()[0]
    finally:
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-183 — assert used · `tests/test_sqli_input_locations.py:65` · B101</summary>

- **File and lines:** `tests/test_sqli_input_locations.py:65`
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
    try:
        stored = conn.execute("SELECT email FROM users WHERE username='maya'").fetchone()[0]
        others = conn.execute("SELECT COUNT(*) FROM users WHERE email=?", (payload,)).fetchone()[0]
    finally:
        conn.close()
    assert stored == payload and others == 1  # only maya's row changed


@pytest.mark.parametrize("payload", PAYLOADS)
def test_payload_in_flag_submission_is_just_a_wrong_flag(client, app, payload):
    login_as(client, "maya")
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-184 — assert used · `tests/test_sqli_input_locations.py:71` · B101</summary>

- **File and lines:** `tests/test_sqli_input_locations.py:71`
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


@pytest.mark.parametrize("payload", PAYLOADS)
def test_payload_in_flag_submission_is_just_a_wrong_flag(client, app, payload):
    login_as(client, "maya")
    assert client.post("/submit/1", data={"flag": payload}).status_code in (302, 400)
    conn = sqlite3.connect(app.config["DATABASE"])
    try:
        assert conn.execute("SELECT COUNT(*) FROM solves").fetchone()[0] == 0
    finally:
        conn.close()
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-185 — assert used · `tests/test_sqli_input_locations.py:74` · B101</summary>

- **File and lines:** `tests/test_sqli_input_locations.py:74`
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
def test_payload_in_flag_submission_is_just_a_wrong_flag(client, app, payload):
    login_as(client, "maya")
    assert client.post("/submit/1", data={"flag": payload}).status_code in (302, 400)
    conn = sqlite3.connect(app.config["DATABASE"])
    try:
        assert conn.execute("SELECT COUNT(*) FROM solves").fetchone()[0] == 0
    finally:
        conn.close()
    assert _tables_intact(app)
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-186 — assert used · `tests/test_sqli_input_locations.py:77` · B101</summary>

- **File and lines:** `tests/test_sqli_input_locations.py:77`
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
    conn = sqlite3.connect(app.config["DATABASE"])
    try:
        assert conn.execute("SELECT COUNT(*) FROM solves").fetchone()[0] == 0
    finally:
        conn.close()
    assert _tables_intact(app)
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

</details>

<details>
<summary><code>tests/test_sqli_input_locations.py</code> · B105 · 2 finding(s) (SA-173, SA-176) · hardcoded password string</summary>

<details>
<summary>SA-173 — hardcoded password string · `tests/test_sqli_input_locations.py:36` · B105</summary>

- **File and lines:** `tests/test_sqli_input_locations.py:36`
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


@pytest.mark.parametrize("payload", PAYLOADS)
def test_login_headers_and_cookies_with_payload_do_not_authenticate_or_crash(client, app, payload):
    response = client.post(
        "/login", data={"identity": "nobody", "password": "wrong"},
        headers={"User-Agent": payload, "X-Forwarded-For": payload, "Referer": payload, "X-Real-IP": payload},
    )
    assert response.status_code < 500
    assert b"Invalid credentials." in client.post("/login", data={"identity": "nobody", "password": "x"},
                                                 follow_redirects=True).data
```

**Scanner explanation:** Possible hardcoded password: 'wrong'

</details>

<details>
<summary>SA-176 — hardcoded password string · `tests/test_sqli_input_locations.py:40` · B105</summary>

- **File and lines:** `tests/test_sqli_input_locations.py:40`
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
    response = client.post(
        "/login", data={"identity": "nobody", "password": "wrong"},
        headers={"User-Agent": payload, "X-Forwarded-For": payload, "Referer": payload, "X-Real-IP": payload},
    )
    assert response.status_code < 500
    assert b"Invalid credentials." in client.post("/login", data={"identity": "nobody", "password": "x"},
                                                 follow_redirects=True).data
    client.set_cookie("session", payload)
    assert client.get("/dashboard").status_code in (301, 302, 401, 403)
    assert _tables_intact(app)

```

**Scanner explanation:** Possible hardcoded password: 'x'

</details>

</details>
