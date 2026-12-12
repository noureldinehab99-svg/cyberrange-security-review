# Security Review Report

Reviewed changes: `96ef371` → `970baae` · generated 2026-12-12T20:42:33+00:00

> This report is advisory. Nothing here was changed, committed or merged by the agent: every finding needs a human decision.

## Summary

| Total | Actionable | Needs review | Likely false positive | Suppressed (human-approved) | Pending human review |
|---|---|---|---|---|---|
| 18 | 2 | 0 | 16 | 0 | 18 |

## Scanner status

| Scanner | Status | Message |
|---|---|---|
| bandit | ok | scanned 3 file(s) |
| pip-audit | ok | not run: requirements.txt not changed |

## Not scanned

- **pip-audit** (requirements.txt): requirements.txt not changed

## Findings requiring review

### SA-001 — hardcoded password string
- **File and lines:** `docs/findings/evidence/F-04/repro_f04.py:32`
- **Rule / CWE:** B105 / CWE-259
- **Reported by:** bandit
- **Severity:** medium
- **Confidence:** high
- **Verdict:** actionable
- **Human-review status:** pending
- **STRIDE:** Information Disclosure — A hard-coded password or secret can expose protected data or access.
- **Potential impact:** Credentials may be recovered from source code and reused to access protected systems or data.
- **Recommended remediation:** Remove the literal secret, rotate it, and load secrets from environment variables or a secret manager.

**Evidence and explanation:**

A credential-like value is hard-coded directly in the source.
Severity rationale: The hardcoded credential weakness has a baseline impact of medium.
Confidence rationale: The surrounding source lines support the actionable verdict.

**Code context reviewed:**

```
    fh.write("TOP-SECRET-OUTSIDE-UPLOADS")
with open(os.path.join(app.config["UPLOAD_FOLDER"], "ok.txt"), "w") as fh:
    fh.write("hello")

client = app.test_client()
client.post("/login", data={"identity": "maya", "password": "MayaPass!2026"})  # a PLAYER
print("== Download side: logged in as maya (player) ==")
for url in ["/challenge-file/ok.txt", "/challenge-file/../secret.txt",
            "/challenge-file/%2e%2e/secret.txt", "/challenge-file/../cyberrange.sqlite"]:
    r = client.get(url)
    print(f"GET {url:45} -> {r.status_code}  body starts: {r.data[:28]!r}")
```

**Scanner explanation:** Possible hardcoded password: 'MayaPass!2026'

### SA-002 — hardcoded password string
- **File and lines:** `docs/findings/evidence/F-04/repro_f04.py:40`
- **Rule / CWE:** B105 / CWE-259
- **Reported by:** bandit
- **Severity:** medium
- **Confidence:** high
- **Verdict:** actionable
- **Human-review status:** pending
- **STRIDE:** Information Disclosure — A hard-coded password or secret can expose protected data or access.
- **Potential impact:** Credentials may be recovered from source code and reused to access protected systems or data.
- **Recommended remediation:** Remove the literal secret, rotate it, and load secrets from environment variables or a secret manager.

**Evidence and explanation:**

A credential-like value is hard-coded directly in the source.
Severity rationale: The hardcoded credential weakness has a baseline impact of medium.
Confidence rationale: The surrounding source lines support the actionable verdict.

**Code context reviewed:**

```
            "/challenge-file/%2e%2e/secret.txt", "/challenge-file/../cyberrange.sqlite"]:
    r = client.get(url)
    print(f"GET {url:45} -> {r.status_code}  body starts: {r.data[:28]!r}")

client.get("/logout")
client.post("/login", data={"identity": "sara", "password": "SaraPass!2026"})  # an AUTHOR
print("\n== Upload side: logged in as sara (author), filename '../pwned.txt' ==")
r = client.post("/manage/new", content_type="multipart/form-data",
                data={"title": "t", "category": "c", "description": "d", "points": "1", "flag": "f",
                      "hint": "h", "file": (io.BytesIO(b"harmless test content"), "../pwned.txt")})
print(f"POST /manage/new -> {r.status_code}")
```

**Scanner explanation:** Possible hardcoded password: 'SaraPass!2026'

## Likely false positives

16 finding(s) look safe from the surrounding code. Expand to check the reasoning; approve one with `approve-fp` only after you agree.

<details>
<summary><code>tests/test_F04_path_traversal.py</code> · B101 · 16 finding(s) (SA-003, SA-004, SA-005, SA-006, SA-007, SA-008, SA-009, SA-010, SA-011, SA-012, SA-013, SA-014, SA-015, SA-016, SA-017, SA-018) · assert used</summary>

<details>
<summary>SA-003 — assert used · `tests/test_F04_path_traversal.py:32` · B101</summary>

- **File and lines:** `tests/test_F04_path_traversal.py:32`
- **Rule / CWE:** B101 / CWE-703
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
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

# ---- download side -------------------------------------------------------------
def test_legitimate_challenge_file_still_downloads(client, uploads):
    login_as(client, "maya")
    r = client.get("/challenge-file/ok.txt")
    assert r.status_code == 200
    assert r.data == b"hello challenge file"
    assert "attachment" in r.headers["Content-Disposition"]


@pytest.mark.parametrize("url", [
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-004 — assert used · `tests/test_F04_path_traversal.py:33` · B101</summary>

- **File and lines:** `tests/test_F04_path_traversal.py:33`
- **Rule / CWE:** B101 / CWE-703
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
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
# ---- download side -------------------------------------------------------------
def test_legitimate_challenge_file_still_downloads(client, uploads):
    login_as(client, "maya")
    r = client.get("/challenge-file/ok.txt")
    assert r.status_code == 200
    assert r.data == b"hello challenge file"
    assert "attachment" in r.headers["Content-Disposition"]


@pytest.mark.parametrize("url", [
    "/challenge-file/../secret.txt",
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-005 — assert used · `tests/test_F04_path_traversal.py:34` · B101</summary>

- **File and lines:** `tests/test_F04_path_traversal.py:34`
- **Rule / CWE:** B101 / CWE-703
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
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
def test_legitimate_challenge_file_still_downloads(client, uploads):
    login_as(client, "maya")
    r = client.get("/challenge-file/ok.txt")
    assert r.status_code == 200
    assert r.data == b"hello challenge file"
    assert "attachment" in r.headers["Content-Disposition"]


@pytest.mark.parametrize("url", [
    "/challenge-file/../secret.txt",
    "/challenge-file/%2e%2e/secret.txt",
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-006 — assert used · `tests/test_F04_path_traversal.py:47` · B101</summary>

- **File and lines:** `tests/test_F04_path_traversal.py:47`
- **Rule / CWE:** B101 / CWE-703
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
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
    "/challenge-file/../test.sqlite",  # the application database
])
def test_download_path_traversal_is_rejected(client, uploads, url):
    login_as(client, "maya")
    r = client.get(url)
    assert r.status_code in (400, 404)
    assert b"TOP-SECRET-OUTSIDE-UPLOADS" not in r.data
    assert b"SQLite format" not in r.data


def test_anonymous_user_cannot_download(client, uploads):
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-007 — assert used · `tests/test_F04_path_traversal.py:48` · B101</summary>

- **File and lines:** `tests/test_F04_path_traversal.py:48`
- **Rule / CWE:** B101 / CWE-703
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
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
def test_download_path_traversal_is_rejected(client, uploads, url):
    login_as(client, "maya")
    r = client.get(url)
    assert r.status_code in (400, 404)
    assert b"TOP-SECRET-OUTSIDE-UPLOADS" not in r.data
    assert b"SQLite format" not in r.data


def test_anonymous_user_cannot_download(client, uploads):
    r = client.get("/challenge-file/ok.txt")
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-008 — assert used · `tests/test_F04_path_traversal.py:49` · B101</summary>

- **File and lines:** `tests/test_F04_path_traversal.py:49`
- **Rule / CWE:** B101 / CWE-703
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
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
def test_download_path_traversal_is_rejected(client, uploads, url):
    login_as(client, "maya")
    r = client.get(url)
    assert r.status_code in (400, 404)
    assert b"TOP-SECRET-OUTSIDE-UPLOADS" not in r.data
    assert b"SQLite format" not in r.data


def test_anonymous_user_cannot_download(client, uploads):
    r = client.get("/challenge-file/ok.txt")
    assert r.status_code == 302 and "/login" in r.headers["Location"]
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-009 — assert used · `tests/test_F04_path_traversal.py:54` · B101</summary>

- **File and lines:** `tests/test_F04_path_traversal.py:54`
- **Rule / CWE:** B101 / CWE-703
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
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
    assert b"SQLite format" not in r.data


def test_anonymous_user_cannot_download(client, uploads):
    r = client.get("/challenge-file/ok.txt")
    assert r.status_code == 302 and "/login" in r.headers["Location"]


# ---- upload side ---------------------------------------------------------------
def test_upload_filename_cannot_escape_upload_folder(client, uploads, tmp_path):
    login_as(client, "sara")  # author
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-010 — assert used · `tests/test_F04_path_traversal.py:61` · B101</summary>

- **File and lines:** `tests/test_F04_path_traversal.py:61`
- **Rule / CWE:** B101 / CWE-703
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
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

# ---- upload side ---------------------------------------------------------------
def test_upload_filename_cannot_escape_upload_folder(client, uploads, tmp_path):
    login_as(client, "sara")  # author
    r = _create_challenge(client, "../pwned.txt")
    assert r.status_code == 302
    assert not (tmp_path / "pwned.txt").exists()          # nothing written outside
    saved = [p.name for p in uploads.iterdir() if p.name != "ok.txt"]
    assert len(saved) == 1 and saved[0].endswith("pwned.txt")  # stored inside, sanitised


```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-011 — assert used · `tests/test_F04_path_traversal.py:62` · B101</summary>

- **File and lines:** `tests/test_F04_path_traversal.py:62`
- **Rule / CWE:** B101 / CWE-703
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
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
# ---- upload side ---------------------------------------------------------------
def test_upload_filename_cannot_escape_upload_folder(client, uploads, tmp_path):
    login_as(client, "sara")  # author
    r = _create_challenge(client, "../pwned.txt")
    assert r.status_code == 302
    assert not (tmp_path / "pwned.txt").exists()          # nothing written outside
    saved = [p.name for p in uploads.iterdir() if p.name != "ok.txt"]
    assert len(saved) == 1 and saved[0].endswith("pwned.txt")  # stored inside, sanitised


@pytest.mark.parametrize("name", ["shell.php", "page.html", "noextension", "evil.svg"])
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-012 — assert used · `tests/test_F04_path_traversal.py:64` · B101</summary>

- **File and lines:** `tests/test_F04_path_traversal.py:64`
- **Rule / CWE:** B101 / CWE-703
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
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
    login_as(client, "sara")  # author
    r = _create_challenge(client, "../pwned.txt")
    assert r.status_code == 302
    assert not (tmp_path / "pwned.txt").exists()          # nothing written outside
    saved = [p.name for p in uploads.iterdir() if p.name != "ok.txt"]
    assert len(saved) == 1 and saved[0].endswith("pwned.txt")  # stored inside, sanitised


@pytest.mark.parametrize("name", ["shell.php", "page.html", "noextension", "evil.svg"])
def test_upload_with_disallowed_type_is_rejected(client, uploads, name):
    login_as(client, "sara")
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-013 — assert used · `tests/test_F04_path_traversal.py:71` · B101</summary>

- **File and lines:** `tests/test_F04_path_traversal.py:71`
- **Rule / CWE:** B101 / CWE-703
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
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

@pytest.mark.parametrize("name", ["shell.php", "page.html", "noextension", "evil.svg"])
def test_upload_with_disallowed_type_is_rejected(client, uploads, name):
    login_as(client, "sara")
    r = _create_challenge(client, name)
    assert r.status_code == 400
    assert [p.name for p in uploads.iterdir()] == ["ok.txt"]


def test_same_filename_does_not_overwrite_existing_file(client, uploads):
    login_as(client, "sara")
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-014 — assert used · `tests/test_F04_path_traversal.py:72` · B101</summary>

- **File and lines:** `tests/test_F04_path_traversal.py:72`
- **Rule / CWE:** B101 / CWE-703
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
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
@pytest.mark.parametrize("name", ["shell.php", "page.html", "noextension", "evil.svg"])
def test_upload_with_disallowed_type_is_rejected(client, uploads, name):
    login_as(client, "sara")
    r = _create_challenge(client, name)
    assert r.status_code == 400
    assert [p.name for p in uploads.iterdir()] == ["ok.txt"]


def test_same_filename_does_not_overwrite_existing_file(client, uploads):
    login_as(client, "sara")
    _create_challenge(client, "ok.txt", b"attacker replacement")
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-015 — assert used · `tests/test_F04_path_traversal.py:78` · B101</summary>

- **File and lines:** `tests/test_F04_path_traversal.py:78`
- **Rule / CWE:** B101 / CWE-703
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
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


def test_same_filename_does_not_overwrite_existing_file(client, uploads):
    login_as(client, "sara")
    _create_challenge(client, "ok.txt", b"attacker replacement")
    assert (uploads / "ok.txt").read_text() == "hello challenge file"


def test_upload_size_limit_is_configured(app):
    limit = app.config.get("MAX_CONTENT_LENGTH")
    assert limit is not None and limit <= 50 * 1024 * 1024
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-016 — assert used · `tests/test_F04_path_traversal.py:83` · B101</summary>

- **File and lines:** `tests/test_F04_path_traversal.py:83`
- **Rule / CWE:** B101 / CWE-703
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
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
    assert (uploads / "ok.txt").read_text() == "hello challenge file"


def test_upload_size_limit_is_configured(app):
    limit = app.config.get("MAX_CONTENT_LENGTH")
    assert limit is not None and limit <= 50 * 1024 * 1024


def test_symlink_inside_uploads_pointing_outside_is_rejected(client, uploads, tmp_path):
    link = uploads / "link.txt"
    try:
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-017 — assert used · `tests/test_F04_path_traversal.py:94` · B101</summary>

- **File and lines:** `tests/test_F04_path_traversal.py:94`
- **Rule / CWE:** B101 / CWE-703
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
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
        os.symlink(tmp_path / "secret.txt", link)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks are not available on this system")
    login_as(client, "maya")
    r = client.get("/challenge-file/link.txt")
    assert r.status_code == 404
    assert b"TOP-SECRET-OUTSIDE-UPLOADS" not in r.data
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

<details>
<summary>SA-018 — assert used · `tests/test_F04_path_traversal.py:95` · B101</summary>

- **File and lines:** `tests/test_F04_path_traversal.py:95`
- **Rule / CWE:** B101 / CWE-703
- **Reported by:** bandit
- **Severity:** low
- **Confidence:** low
- **Verdict:** likely_false_positive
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
    except (OSError, NotImplementedError):
        pytest.skip("symlinks are not available on this system")
    login_as(client, "maya")
    r = client.get("/challenge-file/link.txt")
    assert r.status_code == 404
    assert b"TOP-SECRET-OUTSIDE-UPLOADS" not in r.data
```

**Scanner explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

</details>

</details>
