# CyberRange — Security Review Agent

## Objective

Build an AI-assisted security review agent that analyzes GitHub Pull Requests (PRs) for the CyberRange Flask application. It should help reviewers identify, validate, and prioritize security issues—not replace human review.

## Requirements

- Review only files and lines changed in the PR.
- Run at least two security scanners, such as Bandit, Semgrep, and `pip-audit`.
- Normalize scanner results into a common finding format and correlate duplicate or related findings.
- Validate findings using code context; distinguish actionable issues from likely false positives.
- Map validated findings to STRIDE categories and explain the reasoning.
- Assign severity and confidence, with supporting evidence.
- Keep a record of reviewed false positives so they can be recognized in future reviews. False-positive decisions must be human-approved and scoped appropriately.
- Handle scanner errors or unavailable tools gracefully and report what was not scanned.
- Generate both Markdown and JSON reports.
- Integrate with GitHub Actions to run on PR events and upload the report as an artifact. A PR comment or summary may also be provided.
- Require human review and approval. The agent must not automatically modify, commit, or merge source code.

## Report Contents

Each finding should include:

- Finding ID and title
- File and line number(s)
- Severity and confidence
- Security category / STRIDE mapping
- Evidence and explanation
- Potential impact
- Recommended remediation
- Human-review status

## Deliverables

- Agent implementation under `security_agent/`
- GitHub Actions workflow under `.github/workflows/security-review.yml`
- Generated reports under `security_reports/`
- Completed `AGENT_CHALLENGE.md`
- README documentation describing setup, execution, limitations, and how reviewers use the results

## Evaluation Focus

The solution should demonstrate meaningful scanner integration, PR-change awareness, finding correlation, contextual validation, explainable STRIDE mapping, false-positive handling, useful reports, graceful failure handling, and a clear human-in-the-loop workflow.

---

# Implementation status (completed by the team)

All requirements below are implemented. Paths are relative to the repository root. To reproduce everything, run the
command in the README (section 3): `python -m security_agent.m4_cli pipeline --base <BASE_SHA> --head <HEAD_SHA> --out security_reports/ --repo .`

## Requirements

| # | Requirement | Where it is implemented | Tests / evidence |
|---|---|---|---|
| 1 | Review only files and lines changed in the PR | `security_agent/diff.py`: `get_changed_lines()` runs `git diff --unified=0 BASE...HEAD`, handles new, deleted and renamed files, keeps only `.py` files and `requirements.txt`. `security_agent/normalize.py` drops every result that is outside the changed lines. `cli.py` passes only changed `.py` files to Bandit. | `tests/test_agent_diff.py`, `tests/test_agent_normalize.py` |
| 2 | At least two scanners | Bandit: `security_agent/scanners/bandit_scanner.py`. pip-audit: `security_agent/scanners/pip_audit_scanner.py` (runs only when `requirements.txt` changed). Both run through `subprocess` with a timeout (120 s and 180 s). | `tests/test_agent_scanners.py`; `security_reports/sample/` shows both scanners producing findings |
| 3 | Normalize results into one format and correlate duplicates | Common `Finding` and `ScannerStatus` objects: `security_agent/models.py`, field list in `security_agent/CONTRACT.md`. Conversion: `normalize.py` (`normalize_bandit`, `normalize_pip_audit`). Correlation by file, overlapping lines and CWE or rule family, with every tool kept in `sources`: `correlate.py`. | `tests/test_agent_models.py`, `tests/test_agent_normalize.py`, `tests/test_agent_correlate.py`; sample input `tests/fixtures/sample_intermediate.json` |
| 4 | Validate with code context; separate actionable issues from likely false positives | `security_agent/validate.py`: `validate_finding()` reads about 10 lines around the finding and sets `verdict` to `actionable`, `likely_false_positive` or `needs_review`, with the reasoning stored in `evidence`. Handles SQL, shell, secrets, debug, eval, YAML, pickle and dependency findings; refuses paths outside the repository. | `tests/test_member4_agent.py` (for example `test_contextual_validation_actionable_sql_with_user_input`, `test_parameterized_sql_is_likely_false_positive`), `docs/findings/evidence/agent-validate/` |
| 5 | Map validated findings to STRIDE and explain | `security_agent/stride.py`: rules table (CWE, Bandit rule id or weakness class to a STRIDE category) with a one-sentence reason for every entry; weakness classes come from `security_agent/classify.py`; anything unreliable is reported as `Unmapped`. | `test_stride_uses_cwe_and_includes_reason`, `test_debug_stride_explanation_is_about_debug_not_credentials` |
| 6 | Severity and confidence with supporting evidence | `security_agent/severity.py`: `assess()` derives both from the weakness type, the verdict, scanner agreement and evidence strength, and writes a severity rationale and a confidence rationale into the report. | `test_severity_and_confidence_use_verdict_and_evidence` |
| 7 | Record of reviewed false positives, human-approved and scoped | `security_agent/false_positives.py` and `security_agent/false_positives.json`. Each record: fingerprint (rule + file + SHA-256 of the normalized code), scope (`file` or `rule`), reason, `approved_by`, date. Command: `python -m security_agent.m4_cli approve-fp ...`; `--scope rule` also needs `--confirm-rule-scope`. The pipeline only reads the store, and incomplete or unapproved records never suppress. Matches appear as *suppressed (human-approved)* and stay visible. | `test_false_positive_requires_human_approval_and_fingerprint`, `test_rule_scope_requires_explicit_confirmation`, `test_unapproved_or_incomplete_records_never_suppress`, `test_file_scoped_approval_does_not_match_other_file_or_changed_code`, `test_member4_approve_fp_cli_command_writes_only_after_human_command` |
| 8 | Handle scanner errors or unavailable tools and report what was not scanned | A missing tool, a crash, bad output or a timeout becomes a `ScannerStatus` (`ok`, `failed`, `unavailable`) and never an exception (`scanners/__init__.py`, `bandit_scanner.py`, `pip_audit_scanner.py`). `cli.py` builds the `not_scanned` list; `report.py` prints the *Scanner status* table and the **Not scanned** section. | `tests/test_agent_scanners.py`, `test_report_lists_scanner_status_and_review_window`; every report in `security_reports/` shows `pip-audit: requirements.txt not changed` |
| 9 | Markdown and JSON reports | `security_agent/report.py` (`write_reports()`) and `security_agent/finalize.py` write `report.md` and `report.json` to `security_reports/`. Text taken from scanned code is escaped or fenced, so a PR cannot inject HTML or Markdown into the report. | `test_finalize_writes_complete_reports_and_not_scanned_section`, `test_report_escapes_html_and_fences_code_context`; real reports in `security_reports/sample/`, `PR20-F-06/`, `PR21-F-07/` |
| 10 | GitHub Actions on PR events and report artifact | `.github/workflows/security-review.yml`: trigger `pull_request`, `permissions: contents: read`, checkout with `fetch-depth: 0` at the PR head, Python 3.12, installs Bandit and pip-audit, runs the agent with the PR base and head SHAs, appends `report.md` to `$GITHUB_STEP_SUMMARY`, uploads `security_reports/` as artifact `security-review-report` (`if: always()`). A PR comment is optional and is not implemented. | Workflow runs on PR #20 and PR #21 (GitHub Actions tab); the reports of those two runs are in `security_reports/PR20-F-06/` and `security_reports/PR21-F-07/` |
| 11 | Human review and approval; no automatic edits, commits or merges | Report writing is restricted to `security_reports/` (`m4_cli._report_dir()`); every finding has `status: pending`; the workflow has read-only permissions and no commit, push or merge step. The only file the tooling can change outside `security_reports/` is `false_positives.json`, and only through the explicit human-run `approve-fp` command. | `test_pipeline_does_not_modify_source_files`, `test_pipeline_rejects_output_directory_outside_security_reports`, `test_report_writer_refuses_output_outside_security_reports` |

## Report contents

Each finding in `report.md` and `report.json` contains:

| Required item | Field in the report |
|---|---|
| Finding ID and title | `id` (`SA-001`...) and `title` |
| File and line number(s) | `file`, `line_start`, `line_end` |
| Severity and confidence | `severity`, `confidence`, plus the written rationale of both |
| Security category / STRIDE mapping | `stride`, `stride_reason`, `rule_id`, `cwe` |
| Evidence and explanation | `verdict`, `evidence`, the scanner explanation and the code context that was reviewed |
| Potential impact | `potential_impact` (from the weakness class) |
| Recommended remediation | `recommended_remediation` (from the weakness class) |
| Human-review status | `status`, always `pending` until a human decides |

## Deliverables

| Deliverable | Location |
|---|---|
| Agent implementation | `security_agent/` |
| GitHub Actions workflow | `.github/workflows/security-review.yml` (tests: `.github/workflows/tests.yml`) |
| Generated reports | `security_reports/` (`sample/`, `PR20-F-06/`, `PR21-F-07/`) |
| Completed `AGENT_CHALLENGE.md` | this file |
| README (setup, execution, limitations, how reviewers use the results) | `README.md` |
| Evaluation against the manual findings | `docs/agent-evaluation.md` |

## Known limits (summary)

The agent finds risky code patterns. It does not understand authorization rules or business logic, so it did not
report the access-control findings fixed in F-06 and F-07. It is a second pair of eyes for the human reviewer, not a
replacement. Details: `README.md` (Limitations) and `docs/agent-evaluation.md`.