# HANDOFF_M6 — Prioritization, final report, submission, F-08/F-09

## Done
- Read the M6 relay plan and reviewed Member 5's PRs #20 and #21.
- Posted two cross-review comments on PR #20 and two on PR #21.
- Created Issue #23 and branch `fix/F-08-output-rendering`; opened PR #25 with five output-rendering regression tests.
- Created Issue #24 and branch `fix/F-09-search-sqli`; opened PR #26. After Member 3's feedback, rebuilt PR #26 on top of the F-08 branch so `/search` uses a static Jinja template and parameterized SQL together; it now has five F-09 tests including HTML escaping for query/result titles.
- Requested Member 3 (`samehjana61-sys`) to review PRs #25/#26/#27; the combined changes require their fresh review; the review request was re-sent after the update.
- Drafted `docs/prioritization.md`, `docs/final-report.md`, `docs/final-checklist.md`, `docs/final-qa-guide.md`, and this handoff on branch `docs/M6-final-submission`; opened documentation PR [#27](https://github.com/noureldinehab99-svg/cyberrange-security-review/pull/27).
- Prepared TMT links for F-08 and F-09 on the F-08 feature branch; these become part of main after PR #25 merges.

## Where things are
- F-08: `app.py`, `tests/test_F08_output_rendering.py`, `docs/findings/F-08.md`, `docs/findings/evidence/F-08/`, PR #25.
- F-09: `app.py`, `tests/test_F09_search_sqli.py`, `docs/findings/F-09.md`, `docs/findings/evidence/F-09/`, PR #26.
- M6 report pack: `docs/prioritization.md`, `docs/final-report.md`, `docs/final-checklist.md`, `docs/final-qa-guide.md`, this handoff note, branch `docs/M6-final-submission`.
- TMT: `docs/threat-model/cyberrange-dfd.png`, `summary.md`, `threat-review.md`, `cyberrange.tm4`.

## Decisions made
- F-08 is High because an authenticated Player controls the Search expression and the existing evidence confirms Jinja evaluation; no RCE is claimed.
- F-09 is Medium because the vulnerable Search query is a SELECT; no database modification is claimed.
- Four findings are explicitly confirmed beyond class material in existing write-ups: F-03, F-05, F-06, F-07. F-04/F-08/F-09 are not counted without course/TA confirmation.
- Prioritization ranks the vulnerable baseline and includes actor, preconditions, severity, likelihood, impact, assets, and remediation status.
- Do not rename `cyberrange.tm4` to `.tm7` without confirming the true TMT file format.

## Known issues / unfinished work
1. PR #25's static-template implementation passed the full suite: **187 passed in 78.07s**. PR #26's earlier parameterization-only commit passed 186 tests, but its HTML concatenation was identified as a regression. PR #26 was rebuilt on top of PR #25 with one static template plus parameterized SQL and an escaping regression test; integrated full CI passed **192 tests in 59.23s** on the latest PR head ([run #49144867798](https://github.com/noureldinehab99-svg/cyberrange-security-review/actions/runs/49144867798)). The Security Review Agent passed.
2. Member 3's review is still requested, not approved, on PRs #25, #26, and #27. Request a fresh review after the latest combined commit.
3. F-08/F-09 and the final report pack are not yet merged to main. PR #26 currently targets the F-08 feature branch; merge PR #25 first, then retarget PR #26 to main.
4. The project root has no `PROJECT_BRIEF.md` in the inspected file listing; Stage 6 says to ask the TA for it and the submission format.
5. The plan asks for `cyberrange.tm7`, but the repo has `cyberrange.tm4`; M2/TA must confirm or export the required native model.
6. The final Q&A is not recorded as held, and no submission has been made.

## Do this first
1. Confirm PR #25 latest full CI and Member 3 approval. Merge PR #25 first.
2. Obtain fresh Member 3 approval on the updated PR #26. After PR #25 is merged, retarget PR #26 from `fix/F-08-output-rendering` to `main`, rerun CI on that head, and merge only when all checks are green. The current combined branch passed 192 tests; the older 186-test SQL-only run is not final combined evidence.
3. Obtain Member 3's review/approval on PR #27; resolve comments and merge only with green GitHub Actions.
4. Merge this documentation PR, then run `pytest -q` on the final `main` and add the actual passing output/Actions link to the evidence/report.
5. Ask the TA about `PROJECT_BRIEF.md` and the required format, and ask M2/TA to confirm the `.tm4`/`.tm7` discrepancy.
6. Hold the team Q&A. Confirm in team chat that no one else will submit. Member 6 submits exactly once.

## Explain-it summary
1. The M6 review owns prioritization, the final report, the final checklist, Q&A, and the single team submission.
2. F-08 covers unsafe rendering: the old helper recompiled HTML containing user-controlled values as Jinja templates.
3. The saved `{{7*7}}` evidence proves expression evaluation only; it does not prove RCE.
4. Static templates and autoescaped context values now protect the Search, dashboard, competition, team, challenge, and management display paths in the F-08 branch.
5. The challenge description's `|safe` bypass was removed.
6. F-09 covers SQL injection in the Search query, which previously interpolated `q` into SQL.
7. The F-09 fix uses bound parameters, a 100-character query limit, and a 100-result cap.
8. The report ranks all nine findings by likelihood/severity and includes attacker roles, preconditions, impact, and assets.
9. The agent is supplemental: its own evaluation says it missed several manual authorization/business-logic findings.
10. The TA format, native TMT model confirmation, team Q&A, final green tests, and one-time submission are human gates that remain to be completed.
