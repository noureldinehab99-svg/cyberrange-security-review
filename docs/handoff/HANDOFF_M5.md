# Hand-off: Member 5 → Member 6

## Done

### Part A: the agent made real
| Item | What was done | Where |
|---|---|---|
| Workflow | Trigger `pull_request`, `permissions: contents: read`, checkout of the PR head with `fetch-depth: 0`, Python 3.12, installs `requirements.txt` + `requirements-agent.txt`, runs the agent with the PR base/head SHAs, appends `report.md` to `$GITHUB_STEP_SUMMARY`, uploads `security_reports/` as artifact `security-review-report` (`if: always()`). It never commits, pushes or merges. A PR comment is not implemented (optional in the brief). | `.github/workflows/security-review.yml` |
| Agent runs on existing PRs | PR #4, #6, #10, #11, #13, #19, #20, #21, plus the starter project as one big "PR". Docs-only PRs (#1, #2, #7, #8) have no `.py` changes, so there is nothing to scan. | `security_reports/PR*/`, `security_reports/starter-vulnerable/` |
| Evaluation | What the agent caught (1 of 7 manual findings), what it missed, which results were false positives (313 of 321 on the team's PRs). | `docs/agent-evaluation.md` |
| README | Setup, local run, GitHub Actions, outputs, false-positive approval, limitations, how a reviewer uses the results. | `README.md` |
| AGENT_CHALLENGE | Every requirement mapped to the file that implements it and the test/evidence. | `AGENT_CHALLENGE.md` |
| Integration check | Ran the final pipeline exactly as the workflow does: reports are written, exit code 0, `--out` outside `security_reports/` is refused (exit 2). `pytest` on this branch: 163 passed, 1 skipped (the symlink test in F-04 is skipped on Windows). With F-06 and F-07 merged the suite has 182 tests, all passing, also with only `requirements.txt` installed (same as `tests.yml`). | n/a |

### Part B: F-06 and F-07
- **F-06**: team page and team activity API had no membership check (IDOR) and returned submitted flags. Fix: `can_view_team()`, 404 for non-members, `submitted_flag` removed. Issue #18, PR #20, `tests/test_F06_team_activity.py` (7 tests).
- **F-07**: `/api/challenge/<id>` returned `SELECT *` (flag hash, drafts); `/team/join` had no brute-force limit. Fix: explicit column list, 404 for drafts, 5 wrong codes per user per 5 minutes then HTTP 429, `hmac.compare_digest`. Issue #17, PR #21, `tests/test_F07_api_exposure.py` (11 tests).
- Write-ups: `docs/findings/F-06.md`, `docs/findings/F-07.md`. Evidence: `docs/findings/evidence/F-06/`, `F-07/` (test output before and after).

## Where things are
| What | Path |
|---|---|
| Workflow | `.github/workflows/security-review.yml` (tests: `tests.yml`) |
| Agent reports | `security_reports/` (`PR4-F-01`, `PR6-F-02`, `PR10-F-03`, `PR11-F-04`, `PR13-agent-part1`, `PR19-F-05-agent-part2`, `PR20-F-06`, `PR21-F-07`, `starter-vulnerable`, `sample`) |
| Evaluation | `docs/agent-evaluation.md` |
| README, requirements mapping | `README.md`, `AGENT_CHALLENGE.md` |
| Findings F-06 / F-07 | `docs/findings/F-06.md`, `F-07.md`, `tests/test_F06_*.py`, `tests/test_F07_*.py` |
| Agent run command | `python -m security_agent.m4_cli pipeline --base <BASE> --head <HEAD> --out security_reports/ --repo .` |
| Actions run evidence (screenshots of the green run on PR #22 and its artifact) | `docs/evidence/agent/` (`actions-run-summary.png`, `actions-artifact.png`) |

## Decisions made
- The agent is **advisory**: it never fails the build because of findings, and every finding has `status: pending`.
- No PR comment: it needs `pull-requests: write` and does not work on fork PRs. The job summary + artifact are enough for the brief.
- The workflow runs the agent code from the PR head. A PR that changes `security_agent/` must be reviewed by hand (documented in the README).
- Historical reports were produced locally with the final agent code on each PR's SHAs (reproduction commands are in `docs/agent-evaluation.md`, section 6). They are not GitHub Actions runs. The real GitHub Actions run is on PR #22 (the M5 PR).
- F-06 and F-07 return **404** (not 403) for forbidden objects so ids cannot be probed. The F-07 lockout is per user, not per IP.
- I did not change any code in `security_agent/` (no integration bug blocked the pipeline). Only note for M3/M4: `m4_cli` has no `--help`; an unknown argument prints `unknown Member 4 command`.

## Known issues
- **F-06/F-07 on `main`**: confirm on GitHub that PR #20 and #21 are merged before you assemble the report. If they are not, merge them first, then rebase `feat/M5-agent-workflow` on `main`.
- The workflow ran on PR #22 (3/3 checks green). Screenshots of the run summary and of the artifact `security-review-report` are in `docs/evidence/agent/`.
- The 1 skipped test (F-04 symlink) is expected on Windows and is not a failure.
- F-06 and F-07 evidence is test output only (no request/response captures or screenshots like F-03/F-04).
- The agent missed 6 of 7 manual findings (authorization and business-logic flaws). This is stated in the README and the evaluation and should appear in the final report's agent summary.
- 90% of findings are Bandit `B101` in test files; they are collapsed as likely false positives. Optional: approve once with `approve-fp --scope rule --confirm-rule-scope`.
- Line endings: working copies on Windows show CRLF changes. Add `.gitattributes` (`* text=auto`) so diffs stay clean.

## Do this first
1. Check PR #20, #21 and #22 (M5) are merged into `main`; pull; run `SECRET_KEY=test pytest -q` (expect green: 182 tests after all merges).
2. Review the M5 PR and F-06/F-07 PRs (2+ comments each), then read `docs/agent-evaluation.md` for the agent section of the final report.
3. Fill the "Linked finding" column in `docs/threat-model/threat-review.md` with F-06 and F-07 where they apply (team data exposure, API data exposure, invite-code guessing).

## Explain-it summary
1. On every pull request GitHub Actions starts `security-review.yml` with read-only permissions.
2. It checks out the PR head with full history, so `git diff BASE...HEAD` works.
3. The agent keeps only changed `.py` lines and `requirements.txt`.
4. Bandit scans the changed files; pip-audit runs only if `requirements.txt` changed.
5. Results are normalized, duplicates merged, and each one is validated with about 10 lines of code context.
6. Each finding gets a STRIDE category with a reason, severity and confidence, and a human-review status of `pending`.
7. Approved false positives (`false_positives.json`) are shown as suppressed, never hidden.
8. `report.md` goes to the job summary and `security_reports/` is uploaded as an artifact; nothing is edited or committed.
9. Evaluation: it caught the SQL injection (F-01) but missed the authorization and logic findings (F-02 to F-07), so human review is still essential.
10. F-06 adds a team-membership check (404 for outsiders); F-07 removes `flag_hash` from the API, hides drafts and rate-limits invite codes.
