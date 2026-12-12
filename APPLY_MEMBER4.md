# Apply the Member 4 package

This ZIP contains **only Member 4's additions**. Extract it into the root of the team repository, keeping the folders.

1. Create the branches as described in `docs/handoff/M4_GITHUB_STEPS.md` (F-05 fix and agent part 2 are two separate PRs).
2. Apply the F-05 change to `app.py` (the only shared file that changes):
   ```bash
   git apply --check patches/app_F05.patch && git apply patches/app_F05.patch
   ```
   `--check` fails without changing anything if someone edited the same lines of `app.py`; resolve that conflict by hand instead of forcing it.
   The patch was verified against the latest team `app.py` (it already contains F-01…F-04).
3. Install dependencies and run the tests (the app refuses to start without `SECRET_KEY`, as in CI):
   ```bash
   pip install -r requirements.txt -r requirements-agent.txt
   SECRET_KEY=local-test pytest -q          # expected: 101 passed
   ```
4. Try the pipeline on any two commits:
   ```bash
   python -m security_agent.m4_cli pipeline --base <BASE_SHA> --head <HEAD_SHA> --out security_reports/ --repo .
   ```

Member 3's files (`CONTRACT.md`, `models.py`, `diff.py`, scanners, `normalize.py`, `correlate.py`, `cli.py`, `__main__.py`) are not part of this package and are unchanged.
Details and limits: `docs/handoff/HANDOFF_M4.md`.
