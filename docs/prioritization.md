# M6 — Finding prioritization

**Prepared:** 13 December 2026  
**Basis:** the vulnerable behaviors documented in `docs/findings/F-01.md` through `F-09.md`. Likelihood and severity refer to the vulnerable baseline before the recorded remediation, not residual risk after a fix. The ordering is qualitative; no unsupported numeric score is assigned.

## Ranking

| Rank | Finding | Likelihood | Severity | Attacker role and preconditions | Main impact and affected assets | Current remediation status |
|---:|---|---|---|---|---|---|
| 1 | [F-04 — Path traversal and arbitrary file read/write](findings/F-04.md) | High | High | Any authenticated Player can attempt the download traversal. Arbitrary upload-path writing needs Author/Admin access. | Reads the SQLite database and application files; author-side upload path can overwrite/write files. Assets: DB, password/flag hashes, invite codes, submissions, source, uploads. | Fixed in PR [#11](https://github.com/noureldinehab99-svg/cyberrange-security-review/pull/11). |
| 2 | [F-03 — Self-service role escalation](findings/F-03.md) | High | High | Any authenticated Player submits a changed role through their own profile. | Elevates Player to Author/Admin-level application management; affects roles, challenge records, uploads, announcements. | Fixed in PR [#10](https://github.com/noureldinehab99-svg/cyberrange-security-review/pull/10). |
| 3 | [F-08 — Template injection and unsafe HTML rendering](findings/F-08.md) | High | High | Any authenticated user controls the Search `q` value. Stored-content paths require an Author/Admin to create challenge or announcement content. | Confirmed Jinja expression evaluation on Search; unsafe challenge description HTML and dynamic HTML rendering affect displayed pages and viewers. Assets: rendered pages, challenge/announcement content, authenticated users. No RCE is claimed. | Fixed and merged to main through PR [#25](https://github.com/noureldinehab99-svg/cyberrange-security-review/pull/25). The final integrated main-branch test run after both F-08 and F-09 merges passed 192 tests (GitHub Actions run [#49161015663](https://github.com/noureldinehab99-svg/cyberrange-security-review/actions/runs/49161015663)). |
| 4 | [F-06 — Team activity IDOR and flag disclosure](findings/F-06.md) | High | High | Any authenticated Player; no membership in the target team is needed. | Exposes other teams' submitted flags, usernames, activity, and team metadata. Assets: flags, submissions, memberships, competition fairness. | Fixed in PR [#20](https://github.com/noureldinehab99-svg/cyberrange-security-review/pull/20). |
| 5 | [F-05 — Duplicate solves and unrestricted flag guessing](findings/F-05.md) | High | Medium | Any authenticated user who belongs to a team can repeat or automate submissions. | Manipulates team scores, permits unbounded failed guesses/writes, and undermines competition integrity. Assets: solves, submissions, flags, scores, leaderboards. | Fixed in PR [#19](https://github.com/noureldinehab99-svg/cyberrange-security-review/pull/19). |
| 6 | [F-02 — Session forgery via hardcoded SECRET_KEY](findings/F-02.md) | High | High | Anonymous attacker who knows the hardcoded fallback signing secret and can send a request. | Forges an authenticated session and reaches protected pages. Assets: session integrity and authenticated routes. | Fixed in PR [#6](https://github.com/noureldinehab99-svg/cyberrange-security-review/pull/6). |
| 7 | [F-07 — API data exposure and invite-code guessing](findings/F-07.md) | High | Medium | Any authenticated Player can enumerate challenge IDs or automate invite-code attempts. | Leaks flag hashes, hints, unpublished challenge data, and may permit unauthorized team joining if an invite code is guessed. Assets: challenge metadata, flag hashes, invite codes, memberships. | Fixed in PR [#21](https://github.com/noureldinehab99-svg/cyberrange-security-review/pull/21). |
| 8 | [F-09 — SQL injection in Search](findings/F-09.md) | High | Medium | Any authenticated user can supply a crafted `q` parameter. The vulnerable query is a read-only SELECT. | Alters the search predicate and can return unintended challenge metadata. No database write or admin access is claimed. Assets: challenge metadata and search-result integrity. | Fixed and merged to main through PR [#26](https://github.com/noureldinehab99-svg/cyberrange-security-review/pull/26). Its integrated implementation passed 192 tests before merge; the final main-branch run after both code merges also passed 192 tests (run [#49161015663](https://github.com/noureldinehab99-svg/cyberrange-security-review/actions/runs/49161015663)). |
| 9 | [F-01 — SQL injection in login identity lookup](findings/F-01.md) | Medium | Medium | Anonymous attacker controls login identity input; the demonstrated reproduction still required a valid admin password. | Manipulates account selection in the login query. The evidence does not establish password-verification bypass. Assets: account lookup and authentication identity. | Fixed in PR [#4](https://github.com/noureldinehab99-svg/cyberrange-security-review/pull/4). |

## Ranking rationale

1. F-04 ranks first because the vulnerable download endpoint was reachable by any logged-in Player and could read the SQLite database; the separate upload-side arbitrary write required Author/Admin access.
2. F-03 ranks next because a normal Player could write their own privileged role and cross the application's management authorization boundary.
3. F-08 is ranked high because the harmless expression test confirms server-side Jinja evaluation from a Player-controlled Search input, while stored HTML content can reach other viewers. This is not evidence of arbitrary code execution.
4. F-06 exposed the exact flag strings of other teams to any logged-in user with one request.
5. F-05 directly undermined the scoring system and allowed automated guessing/repeated submissions.
6. F-02 enabled forged sessions if the known fallback secret was used; the before-fix record describes a forged session reaching the dashboard.
7. F-07 combines exposure of flag hashes/drafts with invite-code guessing controls that were absent before the fix.
8. F-09 changes a read-only search predicate; its impact is narrower than authentication, file-system, or team-secret findings.
9. F-01 is ranked last because the recorded SQL injection selected the wrong account only when the valid admin password was also supplied; password verification was not bypassed.

## Beyond class material count

The existing write-ups explicitly mark **F-03, F-05, F-06, and F-07** as beyond class material. That is four findings, meeting the brief's minimum without assuming that F-04, F-08, or F-09 were outside the taught material.

## Evidence threshold

The repository contains before/after evidence and regression-test records for F-01 through F-09. F-08 reuses the saved Search SSTI screenshot and adds five output-rendering regression tests. F-09 adds five Search SQLi and safe-rendering regression tests. After PR #25 and PR #26 were merged, the full test workflow on the final main-branch commit completed successfully with 192 passing tests (GitHub Actions run [#49161015663](https://github.com/noureldinehab99-svg/cyberrange-security-review/actions/runs/49161015663)).
