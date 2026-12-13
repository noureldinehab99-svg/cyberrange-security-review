# Security Review Agent: Data Contract (Member 3 -> Member 4)

## Purpose
The agent reviews **only the files and lines changed in a Pull Request**. Part 1 (Member 3) finds
those lines, runs the scanners, converts the output into one common format and merges duplicates.
Part 2 (Member 4) reads the result, validates each finding, maps STRIDE, scores severity and writes
the final reports. The agent is read-only: it never edits, commits or merges code.

## How to run
```
python -m security_agent --base BASE_SHA --head HEAD_SHA --out security_reports/
```
Output: `security_reports/intermediate.json`. Exit code `0` = report written (even when scanners
failed; read `scanner_statuses`), `2` = git could not produce the diff (bad SHA, git missing).
Check out `HEAD` first: scanners read the working tree, and line numbers must match the diff.

## intermediate.json
| Key | Type | Meaning |
|---|---|---|
| `schema_version` | string | `"1.0"` |
| `generated_at` | string | UTC ISO timestamp |
| `base`, `head` | string | the SHAs/refs that were compared |
| `changed_files` | object | `{ "file": [[start, end], ...] }`, changed line ranges (inclusive, new file) |
| `findings` | list of Finding | correlated findings on changed lines only |
| `scanner_statuses` | list of ScannerStatus | one entry per scanner |
| `not_scanned` | list of object | `{ "tool", "target", "reason" }`; everything that was NOT scanned and why |

## Finding (17 fields)
| Field | Type | Filled by | Meaning |
|---|---|---|---|
| `id` | string | M3 | `SA-001`, `SA-002`, ... assigned after correlation, sorted by file then line |
| `tool` | string | M3 | primary tool (the one with the highest severity): `bandit`, `pip-audit` |
| `rule_id` | string | M3 | the tool's rule (`B602`, `PYSEC-2023-62`) |
| `title` | string | M3 | short name of the issue |
| `file` | string | M3 | repo-relative path with `/` separators |
| `line_start`, `line_end` | int | M3 | inclusive 1-based lines in the new file |
| `severity` | string | M3 raw, **M4 final** | `unknown`, `low`, `medium`, `high`. Raw tool value; pip-audit gives `unknown` |
| `confidence` | string | M3 raw, **M4 final** | same scale. pip-audit gives `high` (the version is known to be vulnerable) |
| `cwe` | string or null | M3 | `CWE-89`. pip-audit findings use `CWE-1395` |
| `message` | string | M3 | the tool's explanation (merged findings add "Also reported by: ...") |
| `snippet` | string | M3 | the code or requirements line |
| `sources` | list of string | M3 | **every** tool that reported it, sorted |
| `verdict` | string | **M4** | M3 writes `unvalidated`. M4 sets `actionable`, `likely_false_positive` or `needs_review` |
| `evidence` | string | **M4** | M3 writes `""`. M4 writes the reasoning from the code context |
| `stride` | string | **M4** | M3 writes `""` |
| `status` | string | **M4** | human review status. M3 writes `pending` |

## ScannerStatus
`{ "name": "bandit" | "pip-audit", "status": "ok" | "failed" | "unavailable", "message": "..." }`
- `ok`: ran. A message starting with `not run:` means it was skipped on purpose (nothing relevant changed).
- `failed`: started but crashed, timed out, produced bad output or only scanned part of the files.
  Partial results are still returned.
- `unavailable`: the tool is not installed.
Every `failed`/`unavailable`/skipped scanner also appears in `not_scanned`.

## Rules every consumer can rely on
1. Only `.py` files and the **root** `requirements.txt` are reviewed. Deleted files are skipped.
2. A finding is kept only if its lines overlap a changed range. A pip-audit finding is attached to the
   `requirements.txt` line of the package; transitive packages not listed there are ignored.
3. Correlation merges findings with the same file, overlapping lines and the same CWE, rule family or rule.
   Related findings in the same file that do not share these are **not** merged.
4. Scanner problems never raise exceptions; they become a `ScannerStatus` and a `not_scanned` entry.
5. Findings may be added to `false_positives.json` only by a human (Member 4's `approve-fp`). Part 1 never writes it.
