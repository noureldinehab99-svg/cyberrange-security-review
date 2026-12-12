# Security Review Report

Reviewed changes: `43cb84f205d5c112e16afc6173c13038062fa083` → `6bdafbd16959e438bda3240cc0f2581a95adb0d6` · generated 2026-12-12T00:53:30+00:00

> This report is advisory. Nothing here was changed, committed or merged by the agent: every finding needs a human decision.

## Summary

| Total | Actionable | Needs review | Likely false positive | Suppressed (human-approved) | Pending human review |
|---|---|---|---|---|---|
| 3 | 3 | 0 | 0 | 0 | 3 |

## Scanner status

| Scanner | Status | Message |
|---|---|---|
| bandit | ok | scanned 9 file(s) |
| pip-audit | ok | audited 9 dependencies |

## Not scanned

No tools or targets were marked as not scanned.

## Findings requiring review

### SA-001 — hardcoded sql expressions
- **File and lines:** `app.py:142`
- **Rule / CWE:** B608 / CWE-89
- **Reported by:** bandit
- **Severity:** high
- **Confidence:** high
- **Verdict:** actionable
- **Human-review status:** pending
- **STRIDE:** Tampering — SQL injection can alter database queries and the records they modify or return.
- **Potential impact:** An attacker may read, modify, or delete database records and potentially bypass application logic.
- **Recommended remediation:** Use parameterized queries for all user-controlled values; never build SQL with string formatting or concatenation.

**Evidence and explanation:**

SQL text is dynamically constructed and the surrounding code shows user-controlled input or a variable query passed to execute().
Severity rationale: Attacker-controlled input reaches a dangerous operation, supporting high potential impact.
Confidence rationale: The surrounding source lines support the actionable verdict.

**Code context reviewed:**

```
def login():
    if request.method=="POST":
        identity=request.form.get("identity","").strip()
        password=request.form.get("password","")
        # Search by username or email.
        sql = "SELECT * FROM users WHERE username = '%s' OR email = '%s'" % (identity, identity)
        user=db().execute(sql).fetchone()
        if user and check_password_hash(user["password_hash"],password):
            session["user_id"]=user["id"]; session["role"]=user["role"]
            return redirect("/dashboard")
        flash("Invalid credentials.")
```

**Scanner explanation:** Possible SQL injection vector through string-based query construction.

### SA-002 — Vulnerable dependency: flask 2.0.0
- **File and lines:** `requirements.txt:1`
- **Rule / CWE:** PYSEC-2023-62 / CWE-1395
- **Reported by:** pip-audit
- **Severity:** medium
- **Confidence:** high
- **Verdict:** actionable
- **Human-review status:** pending
- **STRIDE:** Tampering — A vulnerable dependency may allow attacker-controlled modification or execution within the application.
- **Potential impact:** A known vulnerable third-party package may expose the application to its documented attack path.
- **Recommended remediation:** Upgrade the affected dependency to a fixed supported version and pin/monitor dependencies.

**Evidence and explanation:**

pip-audit identified a known vulnerability and the changed manifest line matches the affected package.
Severity rationale: The dependency vulnerability weakness has a baseline impact of medium.
Confidence rationale: The surrounding source lines support the actionable verdict.

**Code context reviewed:**

```
Flask==2.0.0
Werkzeug==2.0.0
pytest==8.3.4
```

**Scanner explanation:** flask 2.0.0 has known vulnerability PYSEC-2023-62 (GHSA-m2qf-hxjv-5gpq, CVE-2023-30861). Fix versions: 2.2.5, 2.3.2. When all of the following conditions are met, a response containing data intended for one client may be cached and subsequently sent by a proxy to other clients. If the proxy also caches `Set-Cookie` headers, it may send one client's `session` cookie to other clients. The severity depends on the app Also reported by: pip-audit PYSEC-2023-62; pip-audit PYSEC-2026-2151; pip-audit PYSEC-2026-2151.

### SA-003 — Vulnerable dependency: werkzeug 2.0.0
- **File and lines:** `requirements.txt:2`
- **Rule / CWE:** PYSEC-2022-203 / CWE-1395
- **Reported by:** pip-audit
- **Severity:** medium
- **Confidence:** high
- **Verdict:** actionable
- **Human-review status:** pending
- **STRIDE:** Tampering — A vulnerable dependency may allow attacker-controlled modification or execution within the application.
- **Potential impact:** A known vulnerable third-party package may expose the application to its documented attack path.
- **Recommended remediation:** Upgrade the affected dependency to a fixed supported version and pin/monitor dependencies.

**Evidence and explanation:**

pip-audit identified a known vulnerability and the changed manifest line matches the affected package.
Severity rationale: The dependency vulnerability weakness has a baseline impact of medium.
Confidence rationale: The surrounding source lines support the actionable verdict.

**Code context reviewed:**

```
Flask==2.0.0
Werkzeug==2.0.0
pytest==8.3.4
```

**Scanner explanation:** werkzeug 2.0.0 has known vulnerability PYSEC-2022-203 (CVE-2022-29361). Fix versions: 2.1.1. ** DISPUTED ** Improper parsing of HTTP requests in Pallets Werkzeug v2.1.0 and below allows attackers to perform HTTP Request Smuggling using a crafted HTTP request with multiple requests included inside the body. NOTE: the vendor's position is that this behavior can only occur in unsupported confi Also reported by: pip-audit PYSEC-2023-57; pip-audit PYSEC-2023-58; pip-audit PYSEC-2023-58; pip-audit PYSEC-2023-57; pip-audit PYSEC-2023-221; pip-audit PYSEC-2023-221; pip-audit PYSEC-2026-2043; pip-audit PYSEC-2026-2045; pip-audit PYSEC-2026-1860; pip-audit PYSEC-2026-2046; pip-audit PYSEC-2026-2044; pip-audit PYSEC-2026-2320; pip-audit PYSEC-2026-2046; pip-audit PYSEC-2026-2045; pip-audit PYSEC-2026-2044; pip-audit PYSEC-2026-2043; pip-audit PYSEC-2026-2320; pip-audit PYSEC-2026-3417; pip-audit PYSEC-2026-4312.
