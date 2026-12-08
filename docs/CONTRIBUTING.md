# Contributing

## Branches
- Findings: `fix/F-03-short-name`
- Other work: `chore/...`, `docs/...`, `feat/...`

## Commits
Small and meaningful, for example `fix(F-03): validate role server-side`.

## Workflow
1. `git checkout main && git pull`
2. `git checkout -b <branch-name>`
3. Before opening a PR: `git pull --rebase origin main`
4. Open a PR, wait for review and green Actions, then merge.

## Rules
- Never commit secrets or the SQLite database.
- Every fix needs a regression test.