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

## Flask SECRET_KEY setup

The application requires `SECRET_KEY` to be set before it starts.

Generate a strong random value using Python's `secrets` module (32 random bytes):

```bash
python -c "import secrets; print(secrets.token_hex(32))"
```

Set the generated value as the `SECRET_KEY` environment variable in your local shell or deployment environment.

For PowerShell (current session only):

```powershell
$env:SECRET_KEY = python -c "import secrets; print(secrets.token_hex(32))"
```

For production, store the value in your hosting platform's secret manager or deployment secrets configuration.

Never commit the generated value to source control, put it in application code, or include it in screenshots or logs. Keep it private and stable across restarts for the same deployment.