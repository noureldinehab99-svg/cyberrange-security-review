# Security Review Report

Reviewed changes: `dcd9d7b` → `589fb5e` · generated 2026-12-12T20:42:31+00:00

> This report is advisory. Nothing here was changed, committed or merged by the agent: every finding needs a human decision.

## Summary

| Total | Actionable | Needs review | Likely false positive | Suppressed (human-approved) | Pending human review |
|---|---|---|---|---|---|
| 1 | 0 | 0 | 1 | 0 | 1 |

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

1 finding(s) look safe from the surrounding code. Expand to check the reasoning; approve one with `approve-fp` only after you agree.

<details>
<summary><code>tests/test_F03_role_escalation.py</code> · B101 · 1 finding(s) (SA-001) · assert used</summary>

<details>
<summary>SA-001 — assert used · `tests/test_F03_role_escalation.py:6` · B101</summary>

- **File and lines:** `tests/test_F03_role_escalation.py:6`
- **Rule / CWE:** B101 / CWE-703
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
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
from conftest import login_as

def test_player_cannot_grant_self_admin_via_profile(client):
    login_as(client, "maya")
    client.post("/profile", data={"email": "maya@cyberrange.local", "role": "admin"})
    assert client.get("/manage").status_code == 403
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

</details>
