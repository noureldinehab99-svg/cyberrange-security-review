# Hand-off: Member 3

## Done
- Security Review Agent part 1 in `security_agent/`: `CONTRACT.md`, `models.py`, `diff.py`, `scanners/` (Bandit, pip-audit), `normalize.py`, `correlate.py`, `cli.py`, `__main__.py`.
- Sample `tests/fixtures/sample_intermediate.json` and six agent test files `tests/test_agent_*.py`.
- Real-PR run on merged PR #10 (F-03) produced `intermediate.json`; saved as evidence.
- F-04 (path traversal and unrestricted upload): Issue #12, PR #11, status: <merged / open>.
- Agent part 1 PR: #13 (<link>), status: <merged / open>.
- Reviews posted: F-03 PR #10 (<n> comments), F-08 PR #<n> (<n> comments), F-09 PR #<n> (<n> comments).

## Where things are
- Contract: `security_agent/CONTRACT.md`, `security_agent/models.py`
- CLI: `security_agent/cli.py`
- Sample JSON: `tests/fixtures/sample_intermediate.json`
- Real-PR evidence: `docs/evidence/agent/PR10-intermediate.json`
- F-04: `docs/findings/F-04.md`, `docs/findings/evidence/F-04/`

## Decisions made
- Finding IDs are `SA-001...`, assigned after correlation. `verdict=unvalidated`, `status=pending`, `evidence=""` and `stride=""` are Member 4's to fill.
- pip-audit has no severity, so raw severity is `unknown` and confidence is `high`; CWE-1395.
- Only `.py` files and the root `requirements.txt` are reviewed. pip-audit findings attach to the `requirements.txt` line.
- Scanner problems become `scanner_statuses` + `not_scanned` entries. Exit code is 0 unless git itself fails (2).
- Semgrep is not implemented (optional in the brief).

## Known issues
- Scanners read the working tree, so check out the HEAD commit before running.
- Bandit reports `assert` (B101) in test files; Member 4's validation should treat those as false positives.
- pip-audit needs network access.

## Verification
- Agent unit tests: 37 passed (8 deselected).
- Full project suite on the agent branch: 45 passed.
- Real PR scan on merged PR #10 (F-03):