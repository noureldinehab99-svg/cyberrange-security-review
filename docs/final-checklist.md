# Member 6 — Final submission checklist

Status legend: **Done** = verified in the repository or CI; **Partial** = evidence exists but a required merge/manual confirmation remains; **Open** = a person must complete it.

| Status | Requirement | Evidence / remaining action |
|---|---|---|
| Open | One final team submission only | Member 6 is the sole final submitter and is responsible for exactly one submission. Confirm in the team chat that no other teammate will submit; no submission is recorded yet. |
| Partial | Level 1 DFD: assets, entry points, processes, data stores, flows, trust boundaries | DFD PNG and written summary exist. Member 2 confirmed that `cyberrange.tm4` was created using an older TMT version. Retain it; no rename/conversion is needed unless the TA explicitly asks. |
| Partial | At least 8 findings; at least 4 beyond class | F-01 through F-07 are on main; F-08 and F-09 have Issues/PRs and dedicated write-ups/tests but await merge. Existing beyond-class confirmations: F-03, F-05, F-06, F-07. |
| Partial | Microsoft TMT model; irrelevant threats rejected with reasons; missed threats added | TMT review groups 971 entries into 162 titles, including 4 rejected with justifications; missed application threats are recorded in the summary. The `.tm4` extension is explained by the older TMT version confirmed by M2; retain the native file unless TA asks otherwise. |
| Done | At least 5 findings validated with reproducible evidence | F-01 through F-07 have regression/evidence records in `docs/findings/evidence/`; see each finding write-up. |
| Partial | Prioritization lists attacker role, preconditions, impact, affected assets | Draft is in `docs/prioritization.md` on the M6 documentation branch; merge the documentation PR before submission. |
| Partial | Each fix has a branch, Issue, PR, review comments, meaningful commits | F-01 through F-07 are already merged. F-08/F-09 branches, Issues #23/#24, PRs #25/#26, and commits exist. PR #26 now targets the F-08 branch so it cannot reintroduce unsafe Search rendering; its integrated full suite passed 192 tests on the current PR head. Member 3 review is requested but not yet approved. |
| Partial | Regression test for every fix | F-01 through F-07 have regression tests. F-08 static-template branch passed 187 tests. The integrated F-09 version now passes 192 tests and includes the static-template escaping test. Both F-08/F-09 PRs remain unmerged pending Member 3 review; merge F-08 first, then retarget F-09 to main and rerun. |
| Done | GitHub Actions runs tests on every push and pull request | Verified `.github/workflows/tests.yml` triggers on `push` and `pull_request`. |
| Partial | Complete write-up for every finding | F-01 through F-07 are in main. F-08/F-09 write-ups exist on their feature branches; merge PR #25 and #26 before claiming all nine are on main. |
| Done | Agent: 2+ scanners, changed lines only, normalization, correlation | Implemented in `security_agent/`; documented in `AGENT_CHALLENGE.md`. |
| Done | Agent: contextual validation, STRIDE reasoning, severity/confidence, human-approved false positives | Implemented in `security_agent/` and false-positive approval command; see README and challenge document. |
| Done | Agent: Markdown/JSON reports, Not scanned, pending human review, graceful scanner failure | Report files and agent tests exist under `security_reports/` and `tests/`. |
| Done | `security-review.yml` uploads artifact and never modifies/commits/merges code | Workflow inspected; read-only contents permission and report artifact upload. |
| Done | README, completed AGENT_CHALLENGE, security_reports folder | All are present in repository root. |
| Open | Every member completes the required Q&A | Each member must explain their stage for 10 minutes and then answer questions from other members. The guide exists, but the session is not recorded as completed; record it in the team chat. |

## Last-mile acceptance

Do not submit until:
- PR #25 is reviewed, approved, and merged first. Then retarget dependent PR #26 to `main`, verify its integrated full CI and review approval, and merge it. Finally the `main` test run is green.
- `docs/prioritization.md`, `docs/final-report.md`, `docs/handoff/HANDOFF_M6.md`, and this checklist are merged.
- Treat the unprovided `PROJECT_BRIEF.md` as an external dependency, not a missing task assigned to Member 6; confirm the submission format before upload.
- Retain the `.tm4` model based on M2's version clarification; convert only if the TA explicitly requires it.
- The team confirms in chat that no one else will submit; Member 6 makes exactly one final submission.
