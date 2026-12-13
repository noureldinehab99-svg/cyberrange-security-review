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

**TMT artifact/version clarification (confirmed with Member 2):** `docs/threat-model/cyberrange.tm4` was created using an older version of Microsoft Threat Modeling Tool. This is an environment/version-related format difference, not evidence that the model is missing or invalid. Retain the existing `.tm4` file; do not rename or convert it solely to change the extension unless the TA explicitly requires a different native format. The threat-review document also references an older application baseline; use its line references as baseline analysis, not as current line numbers after M3–M5 changes.

The M6 TMT links are prepared on the F-08 branch for the relevant Search and Manage rows: row 17 → F-09; row 91 → F-08/F-09; rows 95/96 → F-08; rows 99/103/104 → F-08. These table updates become part of main only when PR #25 is merged.

## 3. Security findings

The ranking and attacker preconditions are detailed in [`docs/prioritization.md`](prioritization.md). The table below summarizes all nine findings.

| ID | Finding | Severity | Primary STRIDE | Issue / PR | Status |
|---|---|---|---|---|---|
| F-01 | Login identity SQL injection | Medium | Spoofing | [Issue #3](https://github.com/noureldinehab99-svg/cyberrange-security-review/issues/3) / [PR #4](https://github.com/noureldinehab99-svg/cyberrange-security-review/pull/4) | Fixed/merged |
| F-02 | Hardcoded Flask SECRET_KEY / session forgery | High | Spoofing | [Issue #5](https://github.com/noureldinehab99-svg/cyberrange-security-review/issues/5) / [PR #6](https://github.com/noureldinehab99-svg/cyberrange-security-review/pull/6) | Fixed/merged |
| F-03 | Player can change their own role | High | Elevation of Privilege | [Issue #9](https://github.com/noureldinehab99-svg/cyberrange-security-review/issues/9) / [PR #10](https://github.com/noureldinehab99-svg/cyberrange-security-review/pull/10) | Fixed/merged |
| F-04 | Challenge-file path traversal and unsafe upload path | High | Information Disclosure / Tampering | [Issue #12](https://github.com/noureldinehab99-svg/cyberrange-security-review/issues/12) / [PR #11](https://github.com/noureldinehab99-svg/cyberrange-security-review/pull/11) | Fixed/merged |
| F-05 | Duplicate team solves and unrestricted flag guessing | Medium | Tampering / Denial of Service | [Issue #14](https://github.com/noureldinehab99-svg/cyberrange-security-review/issues/14) / [PR #19](https://github.com/noureldinehab99-svg/cyberrange-security-review/pull/19) | Fixed/merged |
| F-06 | Team page/activity IDOR and submitted-flag disclosure | High | Information Disclosure | [Issue #18](https://github.com/noureldinehab99-svg/cyberrange-security-review/issues/18) / [PR #20](https://github.com/noureldinehab99-svg/cyberrange-security-review/pull/20) | Fixed/merged |
| F-07 | Challenge API flag-hash/draft exposure and invite-code guessing | Medium | Information Disclosure / Spoofing | [Issue #17](https://github.com/noureldinehab99-svg/cyberrange-security-review/issues/17) / [PR #21](https://github.com/noureldinehab99-svg/cyberrange-security-review/pull/21) | Fixed/merged |
| F-08 | Server-side template injection and unsafe HTML rendering | High | Tampering / Information Disclosure (potential) | [Issue #23](https://github.com/noureldinehab99-svg/cyberrange-security-review/issues/23) / [PR #25](https://github.com/noureldinehab99-svg/cyberrange-security-review/pull/25) | Fix proposed; PR #25 head CI passed (187 tests in 78.07s, run [#49138079537](https://github.com/noureldinehab99-svg/cyberrange-security-review/actions/runs/49138079537)); unmerged, review pending |
| F-09 | SQL injection in challenge Search | Medium | Information Disclosure / Tampering of query semantics | [Issue #24](https://github.com/noureldinehab99-svg/cyberrange-security-review/issues/24) / [PR #26](https://github.com/noureldinehab99-svg/cyberrange-security-review/pull/26) | Combined safe-template + parameterized SQL passed CI (192 tests in 59.23s, run [#49144867798](https://github.com/noureldinehab99-svg/cyberrange-security-review/actions/runs/49144867798), tested commit `4ffc6f7243eca716b911630b6bcd3531f801631a`); PR unmerged, review pending |

### 3.1 M6 finding detail

**F-08 — Output rendering.** The old `page()` helper recompiles the generated body with `render_template_string`. Search input and stored values were concatenated into that HTML body. The saved capture `docs/findings/evidence/E-06-search-ssti-49.png` records the harmless expression `{{7*7}}` rendering as `49`. The challenge detail template also used `|safe` for its stored description. The F-08 branch changes affected pages to static Jinja templates with context values, enables autoescaping for those values, and removes `|safe` from the challenge description. PR #25 head commit `f5f0423d3f67795e5a2973e427fe43bb71bba640` passed **187 tests in 78.07s** in [GitHub Actions run #49138079537](https://github.com/noureldinehab99-svg/cyberrange-security-review/actions/runs/49138079537). This evidence establishes Jinja expression evaluation, not arbitrary command execution or RCE.

**F-09 — Search SQL injection.** The old Search handler inserted `q` directly into two SQL LIKE predicates using an f-string. PR #26 is now based on the F-08 feature branch and uses the same static template with `q` and `results` passed as context values. It combines that safe rendering with placeholders and bound SQL parameters, a 100-character query limit, and a 100-result cap. A regression test checks escaping of both the query value and result title. The earlier SQLi-only run passed 186 tests but used an unsafe concatenated HTML response; it is not final acceptance. Integrated PR #26 head commit `4ffc6f7243eca716b911630b6bcd3531f801631a` passed **192 tests in 59.23s** ([run #49144867798](https://github.com/noureldinehab99-svg/cyberrange-security-review/actions/runs/49144867798)); the Security Review Agent also passed in [run #49144867768](https://github.com/noureldinehab99-svg/cyberrange-security-review/actions/runs/49144867768). The PR remains unmerged and awaits Member 3 review. The endpoint is a SELECT; the finding does not claim database writes.

## 4. Prioritization

The ranking is available in [`docs/prioritization.md`](prioritization.md). F-04 and F-03 rank highest because of file-system access and self-service privilege escalation. F-08 follows because the Search input is player-controlled and its Jinja evaluation is recorded in an existing capture. F-06 and F-05 affect team secrets and competition scores. F-02 and F-07 affect session and API/invite data. F-09 is narrower because it affects a read-only Search query. F-01 is ranked lower because the demonstrated injection still required a valid admin password.

The existing write-ups explicitly mark **F-03, F-05, F-06, and F-07** as beyond class material. That satisfies the minimum count of four without guessing whether F-04, F-08, or F-09 are outside the taught content.

## 5. Issues, pull requests, and cross-review

The M6 cross-review comments have been posted on both incoming Member 5 pull requests:
- PR #20: two comments about anti-enumeration coverage on the HTML team route and testing that authorization reads the live database role rather than a stale session value.
- PR #21: two comments about serializing invite-attempt count/check/insert and adding an index/retention plan for `join_attempts`.

For the new M6 findings:
- F-08: Issue #23, branch `fix/F-08-output-rendering`, PR #25.
- F-09: Issue #24, branch `fix/F-09-search-sqli`, PR #26. PR #26 currently targets the F-08 feature branch, not `main`, so the safe-rendering commit is in its ancestry and the Search route combines both controls. After PR #25 is merged, retarget PR #26 to `main` and rerun CI.
- Member 3 (`samehjana61-sys`) remains the requested reviewer; the latest commits require a fresh review. A request is not an approval; merge only after review is recorded and GitHub Actions are green.

## 6. Regression tests and GitHub Actions

The main test workflow `.github/workflows/tests.yml` runs on pushes and pull requests, sets up Python 3.12, installs `requirements.txt`, and runs `pytest -q`.

Verified M6 CI status:
- **PR #26 / F-09:** the first isolated SQL-parameterization branch passed 186 tests, but it was found to have reintroduced dynamic HTML concatenation in `/search`. The branch was rebuilt on top of the F-08 branch. The combined route now uses one static Jinja template, bound SQL parameters, a 100-character limit, and a 100-result cap; a fifth test checks escaping of query and result-title values. The integrated implementation-head run [#49144867798](https://github.com/noureldinehab99-svg/cyberrange-security-review/actions/runs/49144867798) passed **192 tests in 59.23s** on tested commit `4ffc6f7243eca716b911630b6bcd3531f801631a`. After the evidence-only documentation sync, the current PR #26 head `57db4ed3770dffa20afcef49e77cc4a28cce06ed` also passed **192 tests in 54.92s** in [run #49157656718](https://github.com/noureldinehab99-svg/cyberrange-security-review/actions/runs/49157656718). The Security Review Agent workflow also passed. The vulnerable baseline failed three SQLi/input-bound/result-cap tests; this is baseline evidence, not evidence for the integrated fix.
- **PR #25 / F-08:** the full test run on head commit `f5f0423d3f67795e5a2973e427fe43bb71bba640` completed successfully with **187 passed in 78.07s** in [GitHub Actions run #49138079537](https://github.com/noureldinehab99-svg/cyberrange-security-review/actions/runs/49138079537). The earlier 61.16s figure referred to an older run and is superseded. The associated Security Review Agent workflow also succeeded. A separate vulnerable-baseline run failed all five F-08 regression tests (182 passed), covering the search expression, challenge description, announcement, team/member, and competition/management output paths. The first test attempt contained over-broad assertions that matched an unrelated CSS color literal `#493c22`; those assertions were narrowed before the successful run.

Existing evidence for F-01 through F-07 is recorded under `docs/findings/evidence/`, including before/after test output and reproduction scripts where documented. F-08 reuses the recorded SSTI screenshot as before evidence and adds five regression tests. F-09 now adds five regression tests, including safe rendering of the search input and result titles. Its earlier four-test CI result is explicitly treated as an intermediate run, not final combined acceptance. Actual after-test output is saved under `docs/findings/evidence/F-08/` and `docs/findings/evidence/F-09/`; only use the recorded GitHub Actions results.

The separate `.github/workflows/security-review.yml` is an advisory PR workflow: it checks out full history, runs the security agent, appends `report.md` to the job summary, and uploads `security_reports/` as an artifact. Its permissions are read-only for repository contents; it does not commit, push, or merge.

## 7. Security Review Agent evaluation

Member 5's `docs/agent-evaluation.md` compares the automated agent against the team's manual findings. It records that the agent detected one of seven manual findings (F-01 SQL injection in the starter baseline) and missed the remaining six, which were largely business-logic, authorization, or configuration issues. On project pull-request scans, the evaluation records a large volume of low-value Bandit `assert` reports in test code. The agent is useful as an additional signal, not as a replacement for manual review.

The pipeline has two scanners (Bandit and pip-audit), changed-line filtering, normalization, correlation, contextual validation, STRIDE/severity reasoning, a human-approved false-positive store, Markdown and JSON reports, scanner-status reporting, and a `Not scanned` section. Its output remains marked for human review; the human reviewer decides.

## 8. Final checklist and submission gates

The itemized checklist is in [`docs/final-checklist.md`](final-checklist.md). The remaining manual gates are:
1. `PROJECT_BRIEF.md` has not been provided; treat it as an external dependency rather than a missing task assigned to Member 6. The required submission format still needs TA confirmation.
2. Member 2 confirmed that `cyberrange.tm4` was created with an older TMT version. Retain the existing model; do not rename or convert it unless the TA explicitly requires it.
3. Obtain Member 3 review/approval on PR #25 and the updated dependent PR #26; resolve comments, merge PR #25 first, retarget PR #26 to `main`, rerun the full suite on that head, then merge PR #26. The F-08 static-template commit passed 187 tests. The integrated F-09/combined Search head passed 192 tests; both PRs remain unmerged pending review.
4. Complete the required Q&A: every member explains their stage for 10 minutes, followed by questions from other members. The guide is prepared, but the session is not yet recorded as completed.
5. Confirm in the team chat that no other teammate will submit. **Member 6 is the sole final submitter and must make exactly one team submission.**

No TA submission or teammate Q&A is claimed as completed in this report.
