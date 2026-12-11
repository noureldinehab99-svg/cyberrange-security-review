# Hand-off: Member 3

## Done
- Agent part 1 in `security_agent/`: contract (`CONTRACT.md`, `models.py`), `diff.py`, `scanners/` (Bandit, pip-audit), `normalize.py`, `correlate.py`, `cli.py`, `__main__.py`.
- Sample `tests/fixtures/sample_intermediate.json` and unit tests `tests/test_agent_*.py`.
- F-04 merged with write-up `docs/findings/F-04.md` and test `tests/test_F04_path_traversal.py`.
- PR links: contract PR #__, pipeline PR #__, F-04 PR #__. Reviewed: F-03 (#10), Member 6's F-08 and F-09.

## Where things are
`security_agent/CONTRACT.md`, `security_agent/models.py`, `security_agent/cli.py`, `tests/fixtures/sample_intermediate.json`, `docs/findings/F-04.md`, `docs/findings/evidence/F-04/`.

## Decisions made
- Finding IDs are `SA-001...` assigned after correlation. `verdict=unvalidated`, `status=pending`, `evidence=""`, `stride=""` are Member 4's to fill.
- pip-audit has no severity, so raw severity is `unknown` and confidence `high`; CWE-1395.
- Only `.py` files and the root `requirements.txt` are reviewed. pip-audit findings attach to the `requirements.txt` line.
- Scanner problems become `scanner_statuses` + `not_scanned` entries; exit code 0 unless git itself fails (2).
- Semgrep is not implemented (optional in the brief).

## Known issues
- Scanners read the working tree, so check out HEAD before running.
- Bandit reports `assert` (B101) in test files; Member 4's validation should treat those as false positives.
- pip-audit needs network access.

## Do this first
Read `security_agent/CONTRACT.md`, then run:
`python -m security_agent --base <BASE_SHA> --head <HEAD_SHA> --out security_reports/`

## Explain-it summary
1. `diff.py` runs `git diff --unified=0 BASE...HEAD` and returns the changed line ranges of `.py` files and `requirements.txt`.
2. Deleted files are skipped; renamed files appear under their new name.
3. Bandit runs on the changed Python files; pip-audit runs only if `requirements.txt` changed.
4. Each scanner has a timeout; a missing tool or a crash becomes a `ScannerStatus`, never an exception.
5. `normalize.py` converts Bandit and pip-audit output into `Finding` objects.
6. It keeps only findings whose lines overlap a changed range.
7. `correlate.py` merges findings in the same file, with overlapping lines and the same CWE/rule family.
8. Every tool that reported a merged finding is kept in `sources`; IDs `SA-001...` are assigned last.
9. `cli.py` writes `security_reports/intermediate.json` with findings, scanner statuses and a not-scanned list.
10. The agent only reads code and writes inside `security_reports/`; Member 4 adds validation, STRIDE, severity and reports.
