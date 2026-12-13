# CyberRange — Final Product Security Review

**Prepared for:** Secure Software Development final project  
**Prepared by:** Member 6  
**Report date:** 13 December 2026  
**Repository:** [noureldinehab99-svg/cyberrange-security-review](https://github.com/noureldinehab99-svg/cyberrange-security-review)  
**Report status:** Final-report draft; M6 implementation PRs and manual submission gates remain open.

> This report distinguishes the findings observed in the vulnerable project baseline from the remediation status visible in GitHub. It does not claim that a PR is merged, a test passed, a Q&A was held, or a submission was made unless that result is verified.

## 1. Introduction and scope

CyberRange is a Flask-based Capture-the-Flag platform. This review consolidates the team's application-security findings, Microsoft Threat Modeling Tool (TMT) review, prioritization, security-agent evaluation, regression testing, and M6 output-rendering/search work.

The relay plan requires at least eight findings, at least four findings beyond class material, and at least five findings validated with reproducible evidence. The project currently documents nine finding IDs, F-01 through F-09. F-01 through F-07 are already represented in the repository's main-branch handoff material. F-08 and F-09 have dedicated issues, branches, tests, write-ups, and open pull requests; they are not described here as merged.

## 2. System overview and threat model

### 2.1 External entities, application processes, and data stores

The Level 1 DFD summary in `docs/threat-model/summary.md` models four external actors:
- Anonymous Visitor
- Player
- Author
- Admin

It groups the Flask application into nine processes:
1. Authentication
2. Challenges
3. Submissions
4. Teams
5. Profile
6. Files
7. Search
8. Manage
9. API

The principal data stores are the SQLite database at `instance/cyberrange.sqlite` and the uploads directory at `instance/uploads`. Security-sensitive records include user password hashes and roles, team invite codes and memberships, challenge flag hashes and publication state, submitted flag values, solve/score rows, uploaded files, and announcement content.

### 2.2 Trust boundaries

The M2 summary identifies the following trust zones/boundaries:
- **Browser:** all requests, URL identifiers, form values, query strings, session cookies, uploaded files, and file contents originate from an untrusted client.
- **Flask:** handles the nine application processes and mediates all browser and data-store interactions.
- **SQLite:** database reads/writes cross the Flask/SQLite boundary.
- **File System:** uploaded-file reads and writes cross the Flask/File System boundary.
- **Role-Based Authorization Boundary:** encloses Manage operations, intended to permit Author/Admin roles only.

### 2.3 DFD and TMT review

The repository contains:
- `docs/threat-model/cyberrange-dfd.png`
- `docs/threat-model/summary.md`
- `docs/threat-model/threat-review.md`
- `docs/threat-model/cyberrange.tm4`

The TMT review records **971 generated threat entries**, consolidated into **162 distinct titles**: **43 accepted**, **4 rejected**, and **115 not applicable**. The four rejected groups have written justifications. The M2 summary also records application-specific concerns that generic TMT generation did not fully capture, including privilege escalation, Search SQL injection/template injection, file traversal/upload abuse, flag guessing/scoring abuse, and team/API data exposure.

**Artifact/version discrepancy requiring human confirmation:** the relay plan's Stage 2 hand-off specifies `docs/threat-model/cyberrange.tm7`, but the repository currently contains `cyberrange.tm4`. The DFD PNG and review documents are present, but the extension mismatch must not be silently relabelled. Ask the M2 member or TA to confirm whether the delivered model is the correct native TMT file and, if not, export/save the required `.tm7` file. The threat-review document also references an older application baseline; use its line references as baseline analysis, not as current line numbers after M3–M5 changes.

The M6 TMT links are prepared on the F-08 branch for the relevant Search and Manage rows: row 17 → F-09; row 91 → F-08/F-09; rows 95/96 → F-08; rows 99/103/104 → F-08. These table updates become part of main only when PR #25 is merged.

## 3. Security findings

The ranking and attacker preconditions are detailed in [`docs/prioritization.md`](prioritization.md). The table below summarizes all nine findings.

| ID | Finding | Severity | Primary STRIDE | Issue / PR | Status |
|---|---|---|---|---|---|
| F-01 | Login identity SQL injection | Medium | Spoofing | [Issue #3](https://github.com/noureldinehab99-svg/cyberrange-security-review/issues/3) / [PR #4](https://github.com/noureldinehab99-svg/cyberrange-security-review/pull/4) | Fixed/merged |
| F-02 | Hardcoded Flask SECRET_KEY / session forgery | High | Spoofing | [Issue #5](https://github.com/noureldinehab99-svg/cyberrange-security-review/issues/5) / [PR #6](https://github.com/noureldinehab99-svg/cyberrange-security-review/pull/6) | Fixed/merged |
| F-03 | Player can change their own role | High | Elevation of Privilege | [Issue #9](https://github.com/noureldinehab99-svg/cyberrange-security-review/issues/9) / [PR #10](https://github.com/noureldinehab99-svg/cyberrange-security-review/pull/10) | Fixed/merged |
| F-04 | Challenge-file path traversal and unsafe upload path | High | Information Disclosure / Tampering | [Issue #12](https://github.com/noureldinehab99-svg/cyberrange-security-review/issues/12) / [PR #11](https://github.com/noureldinehab99-svg/cyberrange-security-review/pull/11) | Fixed/merged |
| F-05 | Duplicate team solves and unrestricted flag guessing | High | Tampering / Denial of Service | [Issue #14](https://github.com/noureldinehab99-svg/cyberrange-security-review/issues/14) / [PR #17](https://github.com/noureldinehab99-svg/cyberrange-security-review/pull/17) | Fixed/merged |
| F-06 | Team page/activity IDOR and submitted-flag disclosure | High | Information Disclosure | [Issue #18](https://github.com/noureldinehab99-svg/cyberrange-security-review/issues/18) / [PR #20](https://github.com/noureldinehab99-svg/cyberrange-security-review/pull/20) | Fixed/merged |
| F-07 | Challenge API flag-hash/draft exposure and invite-code guessing | Medium | Information Disclosure / Spoofing | [Issue #17](https://github.com/noureldinehab99-svg/cyberrange-security-review/issues/17) / [PR #21](https://github.com/noureldinehab99-svg/cyberrange-security-review/pull/21) | Fixed/merged |
| F-08 | Server-side template injection and unsafe HTML rendering | High | Tampering / Information Disclosure (potential) | [Issue #23](https://github.com/noureldinehab99-svg/cyberrange-security-review/issues/23) / [PR #25](https://github.com/noureldinehab99-svg/cyberrange-security-review/pull/25) | Fix proposed; full CI passed (187 tests), Member 3 review pending |
| F-09 | SQL injection in challenge Search | Medium | Information Disclosure / Tampering of query semantics | [Issue #24](https://github.com/noureldinehab99-svg/cyberrange-security-review/issues/24) / [PR #26](https://github.com/noureldinehab99-svg/cyberrange-security-review/pull/26) | Fix proposed; full CI passed (186 tests), Member 3 review pending |

### 3.1 M6 finding detail

**F-08 — Output rendering.** The old `page()` helper recompiles the generated body with `render_template_string`. Search input and stored values were concatenated into that HTML body. The saved capture `docs/findings/evidence/E-06-search-ssti-49.png` records the harmless expression `{{7*7}}` rendering as `49`. The challenge detail template also used `|safe` for its stored description. The F-08 branch changes affected pages to static Jinja templates with context values, enables autoescaping for those values, and removes `|safe` from the challenge description. This evidence establishes template evaluation, not arbitrary command execution or RCE.

**F-09 — Search SQL injection.** The old Search handler inserted `q` directly into two SQL LIKE predicates using an f-string. PR #26 replaces this with placeholders and bound parameters, limits the query to 100 characters, and caps results at 100. The endpoint is a SELECT; the finding does not claim database writes.

## 4. Prioritization

The ranking is available in [`docs/prioritization.md`](prioritization.md). F-04 and F-03 rank highest because of file-system access and self-service privilege escalation. F-08 follows because the Search input is player-controlled and its Jinja evaluation is recorded in an existing capture. F-06 and F-05 affect team secrets and competition scores. F-02 and F-07 affect session and API/invite data. F-09 is narrower because it affects a read-only Search query. F-01 is ranked lower because the demonstrated injection still required a valid admin password.

The existing write-ups explicitly mark **F-03, F-05, F-06, and F-07** as beyond class material. That satisfies the minimum count of four without guessing whether F-04, F-08, or F-09 are outside the taught content.

## 5. Issues, pull requests, and cross-review

The M6 cross-review comments have been posted on both incoming Member 5 pull requests:
- PR #20: two comments about anti-enumeration coverage on the HTML team route and testing that authorization reads the live database role rather than a stale session value.
- PR #21: two comments about serializing invite-attempt count/check/insert and adding an index/retention plan for `join_attempts`.

For the new M6 findings:
- F-08: Issue #23, branch `fix/F-08-output-rendering`, PR #25.
- F-09: Issue #24, branch `fix/F-09-search-sqli`, PR #26.
- Member 3 (`samehjana61-sys`) has been requested as reviewer for both PRs. These review requests are not the same as an approval; merge only after the reviewer has completed the required review and GitHub Actions are green.

## 6. Regression tests and GitHub Actions

The main test workflow `.github/workflows/tests.yml` runs on pushes and pull requests, sets up Python 3.12, installs `requirements.txt`, and runs `pytest -q`.

Verified M6 CI status:
- **PR #26 / F-09:** `CyberRange checks` completed successfully; its log reports **186 passed in 55.62s**. The associated Security Review Agent workflow also completed successfully. The vulnerable-baseline run failed three F-09 tests (183 passed), showing that SQL predicate manipulation, the missing query-length bound, and the missing result cap were detected.
- **PR #25 / F-08:** the corrected full test run completed successfully with **187 passed in 61.16s**. The associated Security Review Agent workflow also succeeded. A separate vulnerable-baseline run failed all five F-08 regression tests (182 passed), covering the search expression, challenge description, announcement, team/member, and competition/management output paths. The first test attempt contained over-broad assertions that matched an unrelated CSS color literal `#493c22`; those assertions were narrowed before the successful run.

Existing evidence for F-01 through F-07 is recorded under `docs/findings/evidence/`, including before/after test output and reproduction scripts where documented. F-08 reuses the recorded SSTI screenshot as before evidence and adds five regression tests. F-09 adds four regression tests. Do not create or attach a fabricated after-test output; link the actual green Actions run after it completes.

The separate `.github/workflows/security-review.yml` is an advisory PR workflow: it checks out full history, runs the security agent, appends `report.md` to the job summary, and uploads `security_reports/` as an artifact. Its permissions are read-only for repository contents; it does not commit, push, or merge.

## 7. Security Review Agent evaluation

Member 5's `docs/agent-evaluation.md` compares the automated agent against the team's manual findings. It records that the agent detected one of seven manual findings (F-01 SQL injection in the starter baseline) and missed the remaining six, which were largely business-logic, authorization, or configuration issues. On project pull-request scans, the evaluation records a large volume of low-value Bandit `assert` reports in test code. The agent is useful as an additional signal, not as a replacement for manual review.

The pipeline has two scanners (Bandit and pip-audit), changed-line filtering, normalization, correlation, contextual validation, STRIDE/severity reasoning, a human-approved false-positive store, Markdown and JSON reports, scanner-status reporting, and a `Not scanned` section. Its output remains marked for human review; the human reviewer decides.

## 8. Final checklist and submission gates

The itemized checklist is in [`docs/final-checklist.md`](final-checklist.md). The remaining manual gates are:
1. Ask the TA for the missing `PROJECT_BRIEF.md` and confirm whether submission is PDF, repository link, ZIP, or a combination.
2. Ask the M2 member/TA to resolve the `.tm4` versus requested `.tm7` TMT model discrepancy.
3. Obtain Member 3 review/approval on PRs #25 and #26, resolve review comments, merge each PR under the repository's review policy, and rerun the full suite on the final main branch. The tested code commits passed CI (PR #25: 187 tests; PR #26: 186 tests); confirm the latest reruns on each current PR head before merging.
4. Hold the required Q&A: every member explains their stage for 10 minutes, followed by questions from other members.
5. Confirm in the team chat that no other teammate will submit. **Only Member 6 submits, and the team must submit once.**

No TA submission or teammate Q&A is claimed as completed in this report.
