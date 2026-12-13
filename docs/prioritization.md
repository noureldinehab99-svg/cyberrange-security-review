# M6 — Finding prioritization

**Prepared:** 13 December 2026  
**Basis:** the vulnerable behaviors documented in `docs/findings/F-01.md` through `F-09.md`. Likelihood and severity refer to the vulnerable baseline before the recorded remediation, not residual risk after a fix. The ordering is qualitative; no unsupported numeric score is assigned.

## Ranking

| Rank | Finding | Likelihood | Severity | Attacker role and preconditions | Main impact and affected assets | Current remediation status |
|---:|---|---|---|---|---|---|
| 1 | [F-04 — Path traversal and arbitrary file read/write](findings/F-04.md) | High | High | Any authenticated Player can attempt the download traversal. Arbitrary upload-path writing needs Author/Admin access. | Reads the SQLite database and application files; author-side upload path can overwrite/write files. Assets: DB, password/flag hashes, invite codes, submissions, source, uploads. | Fixed in PR [#11](https://github.com/noureldinehab99-svg/cyberrange-security-review/pull/11). |
| 2 | [F-03 — Self-service role escalation](findings/F-03.md) | High | High | Any authenticated Player submits a changed role through their own profile. | Elevates Player to Author/Admin-level application management; affects roles, challenge records, uploads, announcements. | Fixed in PR [#10](https://github.com/noureldinehab99-svg/cyberrange-security-review/pull/10). |
| 3 | [F-08 — Template injection and unsafe HTML rendering](findings/F-08.md) | High | High | Any authenticated user controls the Search `q` value. Stored-content paths require an Author/Admin to create challenge or announcement content. | Confirmed Jinja expression evaluation on Search; unsafe challenge description HTML and dynamic HTML rendering affect displayed pages and viewers. Assets: rendered pages, challenge/announcement content, authenticated users. No RCE is claimed. | F-08 static-template changes passed full CI (**187 tests in 78.07s**, run [#49138079537](https://github.com/noureldinehab99-svg/cyberrange-security-review/actions/runs/49138079537), tested commit `f5f0423d3f67795e5a2973e427fe43bb71bba640`); PR #25 remains unmerged pending review. The combined F-09 PR is based on this branch. |
| 4 | [F-06 — Team activity IDOR and flag disclosure](findings/F-06.md) | High | High | Any authenticated Player; no membership in the target team is needed. | Exposes other teams' submitted flags, usernames, activity, and team metadata. Assets: flags, submissions, memberships, competition fairness. | Fixed in PR [#20](https://github.com/noureldinehab99-svg/cyberrange-security-review/pull/20). |
| 5 | [F-05 — Duplicate solves and unrestricted flag guessing](findings/F-05.md) | High | Medium | Any authenticated user who belongs to a team can repeat or automate submissions. | Manipulates team scores, permits unbounded failed guesses/writes, and undermines competition integrity. Assets: solves, submissions, flags, scores, leaderboards. | Fixed in PR [#19](https://github.com/noureldinehab99-svg/cyberrange-security-review/pull/19). |
| 6 | [F-02 — Session forgery via hardcoded SECRET_KEY](findings/F-02.md) | High | High | Anonymous attacker who knows the hardcoded fallback signing secret and can send a request. | Forges an authenticated session and reaches protected pages. Assets: session integrity and authenticated routes. | Fixed in PR [#6](https://github.com/noureldinehab99-svg/cyberrange-security-review/pull/6). |
| 7 | [F-07 — API data exposure and invite-code guessing](findings/F-07.md) | High | Medium | Any authenticated Player can enumerate challenge IDs or automate invite-code attempts. | Leaks flag hashes, hints, unpublished challenge data, and may permit unauthorized team joining if an invite code is guessed. Assets: challenge metadata, flag hashes, invite codes, memberships. | Fixed in PR [#21](https://github.com/noureldinehab99-svg/cyberrange-security-review/pull/21). |
| 8 | [F-09 — SQL injection in Search](findings/F-09.md) | High | Medium | Any authenticated user can supply a crafted `q` parameter. The vulnerable query is a read-only SELECT. | Alters the search predicate and can return unintended challenge metadata. No database write or admin access is claimed. Assets: challenge metadata and search-result integrity. | Combined parameterized-query + static-template implementation is in PR [#26](https://github.com/noureldinehab99-svg/cyberrange-security-review/pull/26), based on PR #25; full CI passed (**192 tests in 59.23s**, run [#49144867798](https://github.com/noureldinehab99-svg/cyberrange-security-review/actions/runs/49144867798), tested commit `4ffc6f7243eca716b911630b6bcd3531f801631a`), PR unmerged and Member 3 review pending. |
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

The existing repository contains before/after evidence and regression-test records for F-01 through F-07. F-08 reuses the saved Search SSTI screenshot and its static-template branch passed the full suite (187 tests in 78.07s; run #49138079537). F-09's earlier parameterization-only branch passed 186 tests, but that run predates the integrated static-template rendering change; the integrated PR #26 code head passed 192 tests in 59.23s (run #49144867798, tested commit `4ffc6f7243eca716b911630b6bcd3531f801631a`); it remains unmerged pending Member 3 review and the ordered merge/retarget process. Do not mark the final checklist complete until PR #25 and the dependent PR #26 are reviewed, merged, and the final main-branch suite is green.
