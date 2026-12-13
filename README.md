# CyberRange: CTF Platform + Security Review Agent

CyberRange is a deliberately vulnerable Flask CTF platform used for a Secure Software Development final project.
The team reviewed it as a product security team, fixed the findings (one branch, Issue and Pull Request each) and built a
**Security Review Agent** that checks every Pull Request in GitHub Actions.

**Run locally only. Never deploy this application to the public internet.**

## 1. Run the application

Requires Python 3.10+ (3.12 is used in CI).

`app.py` refuses to start without a `SECRET_KEY` (finding F-02), so set one first.

```bash
# Linux / macOS
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
export SECRET_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"
python app.py
```

```powershell
# Windows PowerShell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
$env:SECRET_KEY = "change-me-to-a-long-random-value"
python app.py
```

Open http://127.0.0.1:5000. The SQLite database is created automatically in `instance/`.

| Username | Password | Role |
|---|---|---|
| admin | AdminPass!2026 | admin |
| maya | MayaPass!2026 | player |
| omar | OmarPass!2026 | player |
| sara | SaraPass!2026 | author |

Run the tests (a temporary database is used for every test):

```bash
pip install -r requirements.txt
SECRET_KEY=test pytest -q          # PowerShell: $env:SECRET_KEY="test"; pytest -q
```

## 2. Repository map

| Path | What is there |
|---|---|
| `app.py` | The Flask application (with the fixes for F-01 to F-07 merged through reviewed PRs) |
| `tests/` | Regression test for every finding (`test_F0x_*.py`) and unit tests for the agent (`test_agent_*.py`, `test_member4_agent.py`) |
| `security_agent/` | The Security Review Agent (see section 3) |
| `security_reports/` | Reports written by the agent; `sample/`, `PR20-F-06/`, `PR21-F-07/` are real runs |
| `.github/workflows/tests.yml` | Runs `pytest` on every push and pull request |
| `.github/workflows/security-review.yml` | Runs the agent on every pull request and uploads the report |
| `docs/findings/` | One write-up per finding (`F-xx.md`) and the before/after evidence |
| `docs/threat-model/` | Level 1 DFD, Microsoft Threat Modeling Tool model, threat review, summary |
| `docs/handoff/` | Hand-off note of every team member |
| `AGENT_CHALLENGE.md` | The agent requirements and where each one is implemented |

## 3. Security Review Agent

The agent **helps** a human reviewer. It never decides, and it never changes code.

### What it does, in order

1. **PR changes only.** `git diff --unified=0 BASE...HEAD` gives the changed lines of the changed `.py` files and of
   `requirements.txt`. Everything else is ignored (`security_agent/diff.py`).
2. **Two scanners.** Bandit runs on the changed Python files; pip-audit runs only when `requirements.txt` changed. Each
   scanner has a timeout, and a missing or crashing tool becomes a status line, not an exception
   (`security_agent/scanners/`).
3. **Normalize.** Both tools' output becomes one `Finding` format, and results outside the changed lines are dropped
   (`normalize.py`, `models.py`, `CONTRACT.md`).
4. **Correlate.** Duplicate or related results (same file, overlapping lines, same CWE or rule family) become one
   finding that lists every tool in `sources` (`correlate.py`).
5. **Validate with code context.** The agent reads about 10 lines around the finding and sets the verdict to
   `actionable`, `likely_false_positive` or `needs_review`, with the reasoning written out (`validate.py`).
6. **STRIDE, severity, confidence.** A rules table maps the weakness to a STRIDE category with a one-sentence
   explanation; severity and confidence come from the weakness type, the verdict and the evidence, with reasons
   (`stride.py`, `severity.py`, `classify.py`).
7. **Human-approved false positives.** Findings that match an entry in `security_agent/false_positives.json` are shown
   as *suppressed (human-approved)*, never hidden (`false_positives.py`).
8. **Reports.** `report.md` and `report.json` are written to `security_reports/` (`report.py`, `finalize.py`).

### Run it locally

Check out the **head** of the change first (the scanners read the working tree), then from the repository root:

```bash
pip install -r requirements.txt -r requirements-agent.txt
python -m security_agent.m4_cli pipeline --base <BASE_SHA> --head <HEAD_SHA> --out security_reports/ --repo .
```

Example for the last commit: `--base HEAD~1 --head HEAD`.

- Exit code `0`: reports were written, even if a scanner failed (see *Scanner status* and *Not scanned*).
- Exit code `2`: git could not produce the diff, bad arguments, or `--out` is not inside `security_reports/`.
- The command never fails the build because of findings: the agent is advisory.
- Use `security_agent.m4_cli`, not `python -m security_agent`. The latter is the first stage only and writes just
  `intermediate.json`.

### Run it in GitHub Actions

`.github/workflows/security-review.yml` starts on every `pull_request` with `permissions: contents: read`. It checks out
the PR head with full history, installs Python 3.12 and the requirements, runs the same `pipeline` command with the PR
base and head SHAs, and then:

- appends `report.md` to the **job summary** (open the workflow run, the report is on the summary page);
- uploads `security_reports/` as the artifact **`security-review-report`** (download it from the bottom of the run page).

The workflow never commits, pushes or merges anything. A PR comment is not implemented.

### What is in the report

| Section | Meaning |
|---|---|
| Summary | Totals: actionable, needs review, likely false positive, suppressed, pending human review |
| Scanner status | For every scanner: `ok`, `failed` or `unavailable`, with the message |
| Not scanned | Everything that was skipped and why (for example `pip-audit: requirements.txt not changed`) |
| Findings requiring review | Actionable and needs-review findings, sorted by severity |
| Suppressed (human-approved) | Approved false positives, with approver, scope and reason |
| Likely false positives | Collapsed, grouped by file and rule, with the reasoning |

Every finding has an ID (`SA-001`...), file and lines, rule and CWE, the reporting tools, severity and confidence with
their rationale, verdict, STRIDE category with the reason, evidence and the code that was reviewed, potential impact,
recommended remediation, and `Human-review status: pending`.

### How a reviewer uses the results

1. Open the PR, then the *Security Review Agent* run, and read the summary (or download the artifact).
2. Read **Not scanned** first: it tells you what the agent did **not** look at.
3. Go through *Findings requiring review*. Open the file and decide yourself. The agent's verdict is a hint, not a ruling.
4. Skim *Likely false positives* to be sure nothing real was hidden there.
5. Decide, fix or discuss in the PR. The human approves or rejects the PR. Nothing is automatic.

### Approve a false positive (human decision only)

Only after you have read the finding and agree it is safe. `SA-xxx` is the ID in `security_reports/intermediate.json`
of that run:

```bash
python -m security_agent.m4_cli approve-fp --finding-id SA-001 --approved-by "Your Name" --scope file --reason "Why it is safe"
```

- `--scope file` matches only the same rule in the same file with the same code (fingerprint = rule + file + hash of the code).
- `--scope rule` suppresses every finding of that rule in every file and needs `--confirm-rule-scope`.
- This command is the only one that writes `security_agent/false_positives.json`. The pipeline itself only reads it.
  Commit the changed file through a normal reviewed PR.

### Limitations (read these before trusting a clean report)

- **It finds code patterns, not design flaws.** Bandit and pip-audit cannot see broken authorization or business logic.
  The real vulnerabilities fixed in F-06 (team data readable by non-members) and F-07 (flag hash in an API response)
  were **not** reported by the agent; see `docs/agent-evaluation.md`. A clean report does not mean a safe PR.
- Only `.py` files and the root `requirements.txt` are reviewed. Templates, JavaScript, Dockerfiles and workflow files are not.
- Contextual validation is heuristic (a window of about 10 lines, no data-flow analysis), so it can mark a real issue
  as a likely false positive and the other way round. That is why likely false positives stay visible in the report.
- pip-audit needs network access and runs only when `requirements.txt` changed.
- Bandit also reports `assert` statements in test files (B101); the agent marks them as likely false positives.
- The workflow runs the agent code from the PR head. A PR that changes `security_agent/` can change the agent's own
  output, so review such PRs by hand. The workflow has read-only permissions and no secrets.
- Fork PRs: the report is still produced as a job summary and artifact. Commenting on the PR is not supported.
- STRIDE mapping and severity come from fixed rule tables; an unknown weakness is reported as `Unmapped` / `unknown`.

## 4. Team workflow

One finding = one Issue = one branch (`fix/F-xx-short-name`) = one Pull Request = one regression test = one write-up
`docs/findings/F-xx.md`. A PR is merged only after review and green GitHub Actions. See `docs/CONTRIBUTING.md`.

## 5. Safety

Use only localhost or an isolated teaching VM. Do not test systems you do not own. Never commit real credentials,
tokens or personal data.