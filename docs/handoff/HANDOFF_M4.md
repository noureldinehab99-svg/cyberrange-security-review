# Hand-off: Member 4 → Member 5

## Done

### Agent part 2 (`security_agent/`)
| File | What it does |
|---|---|
| `validate.py` | Reads the finding's line ±5 (an 11-line window, bounded at file edges) and sets `verdict` to `actionable`, `likely_false_positive` or `needs_review`, with the reasoning. Handles SQL, secrets, debug, command, eval, YAML, pickle and pip-audit findings. Test files and `# nosec` lines are handled explicitly; paths that escape the repo are refused. |
| `stride.py` | Rules table (CWE or Bandit rule → STRIDE category) with a one-sentence reason for every mapping; a class-based fallback; `Unmapped` when nothing is reliable. |
| `severity.py` | Final `severity` and `confidence` from weakness type, verdict, scanner agreement and evidence, with the reasons written out. |
| `false_positives.py` + `false_positives.json` | Human-approved false-positive store. Fingerprint = rule + file + SHA-256 of the normalized snippet. Scope `file` (exact rule + file + code) or `rule` (every finding of the rule). The pipeline only **reads** it. |
| `report.py`, `finalize.py` | Write `security_reports/report.md` and `report.json`. |
| `m4_cli.py` | `pipeline`, `finalize` and `approve-fp` commands. Member 3's `cli.py` is untouched; `pipeline` calls its `run_review()`. |
| `classify.py` | Shared weakness-class lookup used by STRIDE, severity and the report. |

Report layout: summary table → scanner status table → **Not scanned** → *Findings requiring review* (actionable and
needs-review, sorted by severity) → *Suppressed (human-approved)* (visible, with approver, scope and reason) →
*Likely false positives* (collapsed, grouped per file and rule). Text that comes from the scanned code is escaped or
fenced, so a malicious PR cannot inject HTML or Markdown into the report. `report.json` also carries `scanner_statuses` and
`meta` (base, head, time). Every finding has `status: pending` until a human decides.

### F-05 (`app.py`, already applied on branch `feature/member4-stage4`)
One solve per team and challenge (unique index + `INSERT OR IGNORE`), serialized with `BEGIN IMMEDIATE`; at most 5 wrong
guesses per team and challenge per 5 minutes (HTTP 429 after that); empty, over-long, unpublished and closed-competition
submissions refused; leaderboard scoped to its competition and rendered through Jinja. Write-up with before/after
numbers: `docs/findings/F-05.md`; evidence: `docs/findings/evidence/F-05/`.

## Exact command (one command, PR diff → report.md + report.json)
Check out the PR **head** first (scanners read the working tree), then from the repository root:

```bash
python -m security_agent.m4_cli pipeline --base <BASE_SHA> --head <HEAD_SHA> --out security_reports/ --repo .
```
Exit code `0` = reports written (even if a scanner failed: see *Scanner status* and *Not scanned*), `2` = git could not
produce the diff, bad arguments, or `--out` outside `security_reports/`. The command never fails the build because of
findings: the agent is advisory and a human decides.

> Use `security_agent.m4_cli`, not `python -m security_agent`. The latter is Member 3's stage and only writes `intermediate.json`.

Dependencies: `pip install -r requirements.txt -r requirements-agent.txt` (Bandit, pip-audit). pip-audit needs network access.

## Human approval of a false positive
Only after a reviewer has read the finding and agrees it is safe (`SA-xxx` comes from `security_reports/intermediate.json` of that run):
```bash
python -m security_agent.m4_cli approve-fp --finding-id SA-001 --approved-by "Reviewer Name" --scope file --reason "Why it is safe"
```
`--scope file` matches only the same rule in the same file with the same code. `--scope rule` suppresses **every** finding of
that rule in every file and therefore additionally requires `--confirm-rule-scope`. Commit the changed `false_positives.json`
through a normal reviewed PR. Matching findings are shown as `suppressed (human-approved)`, never hidden.

## For Member 5 (GitHub Actions and docs)
Suggested steps for `.github/workflows/security-review.yml` (trigger `pull_request`, permissions `contents: read`):
```yaml
- uses: actions/checkout@v4
  with:
    fetch-depth: 0                                  # the base commit must exist for git diff
    ref: ${{ github.event.pull_request.head.sha }}  # scanners read the working tree
- uses: actions/setup-python@v5
  with: { python-version: '3.12' }
- run: pip install -r requirements.txt -r requirements-agent.txt
- run: python -m security_agent.m4_cli pipeline --base ${{ github.event.pull_request.base.sha }} --head ${{ github.event.pull_request.head.sha }} --out security_reports/ --repo .
- if: always()
  run: cat security_reports/report.md >> "$GITHUB_STEP_SUMMARY"
- if: always()
  uses: actions/upload-artifact@v4
  with: { name: security-review-report, path: security_reports/ }
```
The agent never writes outside `security_reports/` and never edits, commits or merges source files (tests assert this).
Document in the README: how to read the report, how a reviewer runs `approve-fp`, and the limits below.

## Verification (run on the merged tree, with `SECRET_KEY` set as in CI)
- `pytest -q`: **101 passed**. Agent tests (Member 3 + Member 4): 64 passed. `tests/test_member4_agent.py`: 27 passed. `tests/test_F05_flag_submission.py`: 14 passed.
- F-05 regression tests on the code **before** the fix: 11 of 14 fail; after: 14 of 14 pass.
- `python -m compileall -q app.py security_agent tests`: clean.
- Real pipeline runs on git commits: demonstration change (vulnerable login query + old Flask/Werkzeug) → 3 actionable findings, both scanners ran
  (`security_reports/sample/`); this PR's own change → 0 actionable, 120 likely false positives (all `assert` in test files).
- `approve-fp` → next run shows `suppressed (human-approved)`; `--scope rule` is refused without `--confirm-rule-scope`.

## Known limits (also for the README)
- Only Bandit and pip-audit are implemented (Semgrep is optional). Bandit does not detect IDOR, privilege escalation, CSRF or most XSS/SSTI; those were found by manual review (F-01…F-09), not by the agent.
- Validation is a bounded text-window heuristic, not data-flow analysis. Anything it cannot establish becomes `needs_review`, never `actionable`.
- Fingerprints use the code snippet: changing the flagged code invalidates a `file`-scoped approval on purpose.
- Finding IDs (`SA-001…`) are per run. Approvals use content fingerprints, so they survive renumbering.
- pip-audit needs network access and only checks packages pinned in the root `requirements.txt`.

## Links
- Issue: #14
- Branch: feature/member4-stage4
- Pull request: #16 (base: `main`), https://github.com/noureldinehab99-svg/cyberrange-security-review/pull/16
- PR description contains `Closes #14`.

## Still to do on GitHub (cannot be done from files)
1. Post the two prepared inline review comments from `docs/reviews/M3_F04_PR_REVIEW_COMMENTS.md` on Member 3's F-04 PR (Files changed, click `+` on the line, then Submit review).
2. Merge PR #16 only after a teammate approves it and the `tests` check is green.
3. Message Member 5: "Pipeline command and workflow snippet are in `docs/handoff/HANDOFF_M4.md`; use `security_agent.m4_cli`, not `security_agent`."
