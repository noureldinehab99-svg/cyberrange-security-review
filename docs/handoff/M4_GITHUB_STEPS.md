# Member 4: GitHub steps (copy and paste)

Everything in this package is already tested; these steps only publish it. Replace `<N>` with real numbers.

## 1. Branches and commits (two PRs keep the history clean and the review small)
```bash
git checkout main && git pull
# --- PR A: F-05 fix ---
git checkout -b fix/F-05-flag-submission-scoring
git apply patches/app_F05.patch          # then: do NOT commit the patches/ folder
git add app.py tests/test_F05_flag_submission.py docs/findings/F-05.md docs/findings/evidence/F-05
git commit -m "Fix F-05: one solve per team, rate-limit wrong flags, scope leaderboard"
git push -u origin fix/F-05-flag-submission-scoring

# --- PR B: agent part 2 ---
git checkout main && git checkout -b feature/agent-part2
git add security_agent tests/test_member4_agent.py requirements-agent.txt security_reports docs/handoff/HANDOFF_M4.md docs/handoff/M4_GITHUB_STEPS.md docs/reviews
git commit -m "Add agent part 2: validation, STRIDE, severity, false-positive store, reports"
git push -u origin feature/agent-part2
```
The two PRs do not depend on each other (the agent tests never touch the F-05 code), so they can be reviewed and merged in any order.

## 2. Issue for F-05 (use `.github/ISSUE_TEMPLATE/finding.md`, label: severity-high)
Title: `F-05: Duplicate team solves and unrestricted flag guessing`
Body: copy the *Expected vs actual*, *Impact* and *Reproduction* rows of `docs/findings/F-05.md`, and attach `docs/findings/evidence/F-05/F-05-before.txt`.

## 3. Pull requests (use `.github/pull_request_template.md`)
- PR A body: `Closes #<issue>`; paste the before/after table from `docs/findings/F-05.md`; mention `F-05-test-before.txt` (11 of 14 fail) and `F-05-test-after.txt` (14 pass).
- PR B body: what the agent adds, the exact command from `HANDOFF_M4.md`, and `security_reports/sample/report.md` as an example output.
- Ask a teammate (not yourself) to review each PR; resolve their comments with follow-up commits; merge only when the `tests` check is green.

## 4. Review comments on Member 3's F-04 PR (required: at least 2)
Post the two comments from `docs/reviews/M3_F04_PR_REVIEW_COMMENTS.md` as **inline review comments** (Files changed → line → `+`), then *Submit review*. Suggested review type: **Comment** (or **Request changes** if you want the full-UUID change before merge).

## 5. After merging
- Fill the real Issue / branch / PR links into the *Links* row of `docs/findings/F-05.md` and into `HANDOFF_M4.md`.
- Message Member 5: "Pipeline command and workflow snippet are in `docs/handoff/HANDOFF_M4.md`; use `security_agent.m4_cli`, not `security_agent`."
