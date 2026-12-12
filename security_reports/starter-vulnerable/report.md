# Security Review Report

Reviewed changes: `f8115a2afd26ee6eaab24a2c0dfb9c519005932c` → `6ef8456141b355172b3e92e3a716e1a5bd436ef4` · generated 2026-12-12T20:44:54+00:00

> This report is advisory. Nothing here was changed, committed or merged by the agent: every finding needs a human decision.

## Summary

| Total | Actionable | Needs review | Likely false positive | Suppressed (human-approved) | Pending human review |
|---|---|---|---|---|---|
| 8 | 5 | 1 | 2 | 0 | 8 |

## Scanner status

| Scanner | Status | Message |
|---|---|---|
| bandit | ok | scanned 2 file(s) |
| pip-audit | ok | audited 11 dependencies |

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

### SA-002 — hardcoded sql expressions
- **File and lines:** `app.py:258`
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

@app.route("/search")
@login_required
def search():
    q=request.args.get("q","")
    sql=f"SELECT id,title,category,points FROM challenges WHERE title LIKE '%{q}%' OR category LIKE '%{q}%'"
    rows=db().execute(sql).fetchall()
    return page("<h1>Search</h1><form><input name=q value='"+q+"'><button>Search</button></form><ul>"+
                "".join(f"<li><a href=/challenge/{r['id']}>{r['title']}</a></li>" for r in rows)+"</ul>")

@app.route("/manage")
```

**Scanner explanation:** Possible SQL injection vector through string-based query construction.

### SA-004 — Vulnerable dependency: flask 3.1.0
- **File and lines:** `requirements.txt:1`
- **Rule / CWE:** PYSEC-2026-1377 / CWE-1395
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
Flask==3.1.0
Werkzeug==3.1.3
pytest==8.3.4
```

**Scanner explanation:** flask 3.1.0 has known vulnerability PYSEC-2026-1377 (CVE-2025-47278, GHSA-4grg-w6v8-c28g). Fix versions: 3.1.1. In Flask 3.1.0, the way fallback key configuration was handled resulted in the last fallback key being used for signing, rather than the current signing key. Signing is provided by the `itsdangerous` library. A list of keys can be passed, and it expects the last (top) key in the list to be the most Also reported by: pip-audit PYSEC-2026-2151; pip-audit PYSEC-2026-1377; pip-audit PYSEC-2026-2151.

### SA-005 — Vulnerable dependency: werkzeug 3.1.3
- **File and lines:** `requirements.txt:2`
- **Rule / CWE:** PYSEC-2026-2046 / CWE-1395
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
Flask==3.1.0
Werkzeug==3.1.3
pytest==8.3.4
```

**Scanner explanation:** werkzeug 3.1.3 has known vulnerability PYSEC-2026-2046 (CVE-2025-66221, GHSA-hgf8-39gv-g3f2). Fix versions: 3.1.4. Werkzeug's `safe_join` function allows path segments with Windows device names. On Windows, there are special device names such as `CON`, `AUX`, etc that are implicitly present and readable in every directory. `send_from_directory` uses `safe_join` to safely serve files at user-specified paths under Also reported by: pip-audit PYSEC-2026-2044; pip-audit PYSEC-2026-2320; pip-audit PYSEC-2026-2046; pip-audit PYSEC-2026-2044; pip-audit PYSEC-2026-2320; pip-audit PYSEC-2026-4312.

### SA-006 — Vulnerable dependency: pytest 8.3.4
- **File and lines:** `requirements.txt:3`
- **Rule / CWE:** PYSEC-2026-1845 / CWE-1395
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
Flask==3.1.0
Werkzeug==3.1.3
pytest==8.3.4
```

**Scanner explanation:** pytest 8.3.4 has known vulnerability PYSEC-2026-1845 (CVE-2025-71176, GHSA-6w46-j5rx-g56g). Fix versions: 9.0.3. pytest through 9.0.2 on UNIX relies on directories with the `/tmp/pytest-of-{user}` name pattern, which allows local users to cause a denial of service or possibly gain privileges. Also reported by: pip-audit PYSEC-2026-1845.

### SA-003 — flask debug true
- **File and lines:** `app.py:320`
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

2 finding(s) look safe from the surrounding code. Expand to check the reasoning; approve one with `approve-fp` only after you agree.

<details>
<summary><code>tests/test_smoke.py</code> · B106 · 1 finding(s) (SA-007) · hardcoded password funcarg</summary>

<details>
<summary>SA-007 — hardcoded password funcarg · `tests/test_smoke.py:5` · B106</summary>

- **File and lines:** `tests/test_smoke.py:5`
- **Rule / CWE:** B106 / CWE-259
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
- **Human-review status:** pending
- **STRIDE:** Information Disclosure — A hard-coded parameter password can expose protected data or access.
- **Potential impact:** Credentials may be recovered from source code and reused to access protected systems or data.
- **Recommended remediation:** Remove the literal secret, rotate it, and load secrets from environment variables or a secret manager.

**Evidence and explanation:**

The finding is in test-only code; confirm it is not shipped in production.
Severity rationale: Context indicates the reported pattern is likely safe, so impact is rated low pending human confirmation.
Confidence rationale: The contextual evidence supports a likely false-positive verdict, not a confirmed vulnerability.

**Code context reviewed:**

```
from app import app


def test_login_page_loads():
    app.config.update(TESTING=True, SECRET_KEY='test-only-secret')
    client = app.test_client()
    response = client.get('/login')
    assert response.status_code == 200
```

**Scanner explanation:** Possible hardcoded password: 'test-only-secret'

</details>

</details>

<details>
<summary><code>tests/test_smoke.py</code> · B101 · 1 finding(s) (SA-008) · assert used</summary>

<details>
<summary>SA-008 — assert used · `tests/test_smoke.py:8` · B101</summary>

- **File and lines:** `tests/test_smoke.py:8`
- **Rule / CWE:** B101 / CWE-703
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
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

def test_login_page_loads():
    app.config.update(TESTING=True, SECRET_KEY='test-only-secret')
    client = app.test_client()
    response = client.get('/login')
    assert response.status_code == 200
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

</details>
