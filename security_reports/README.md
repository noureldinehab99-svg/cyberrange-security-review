# security_reports/

The agent writes its output here and **nowhere else** (`intermediate.json`, `report.md`, `report.json`).
In CI the folder is uploaded as the `security-review-report` artifact.

`sample/` is a real report produced by `python -m security_agent.m4_cli pipeline` on a demonstration change that
re-introduces the vulnerable login query (`app.py`) and downgrades Flask and Werkzeug in `requirements.txt`:

| Finding | What it shows |
|---|---|
| SA-001 `app.py:142` B608 | Bandit finding validated as **actionable** (user input reaches a string-built SQL query), STRIDE Tampering |
| SA-002, SA-003 `requirements.txt` | pip-audit findings (PYSEC-2023-62, PYSEC-2022-203) attached to the changed requirement lines |

Both scanners ran (`Scanner status` table). Only lines changed by the change were reviewed. Every finding
is `pending` until a human reviews it; nothing was modified by the agent.
