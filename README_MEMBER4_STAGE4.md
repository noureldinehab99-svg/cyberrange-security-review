# Member 4, Stage 4: what is in this package

- **Agent part 2:** `security_agent/` (`validate.py`, `stride.py`, `severity.py`, `classify.py`, `false_positives.py` + `false_positives.json`, `finalize.py`, `report.py`, `m4_cli.py`).
- **F-05:** `patches/app_F05.patch`, `tests/test_F05_flag_submission.py`, `docs/findings/F-05.md`, `docs/findings/evidence/F-05/` (including the reproduction script `repro_f05.py` and before/after output).
- **Agent tests:** `tests/test_member4_agent.py`.
- **Docs:** `docs/handoff/HANDOFF_M4.md` (read this first), `docs/handoff/M4_GITHUB_STEPS.md`, `docs/reviews/M3_F04_PR_REVIEW_COMMENTS.md`, `APPLY_MEMBER4.md`.
- **Sample output:** `security_reports/sample/` (a real report from the pipeline).

Member 3's agent core is unchanged. Start with `APPLY_MEMBER4.md`.
