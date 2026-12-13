# Final Q&A guide — CyberRange six-member relay

The project plan requires every member to explain their stage for **10 minutes**, then answer questions about parts outside their own stage. Use the repository handoff note and the relevant finding write-ups as the source. Do not claim an exploit consequence that the evidence does not show.

## Suggested 10-minute order

| Member | Explain | Evidence to point at |
|---|---|---|
| 1 | Repository foundation, CI, route inventory, authentication/session risks F-01/F-02 | `docs/01-inventory.md`, `.github/workflows/tests.yml`, `docs/findings/F-01.md`, `F-02.md` |
| 2 | Level 1 DFD, actors, processes, data stores, trust boundaries, TMT accepted/rejected/not-applicable decisions, F-03 | `docs/threat-model/summary.md`, `threat-review.md`, TMT model and DFD |
| 3 | Agent contract, PR diff parsing, scanners, changed-line filtering, normalization/correlation, F-04 | `security_agent/CONTRACT.md`, agent tests, `docs/findings/F-04.md` |
| 4 | Contextual validation, STRIDE, severity/confidence, false-positive approval, reports, F-05 | `security_agent/validate.py`, `stride.py`, `severity.py`, `false_positives.json`, `F-05.md` |
| 5 | GitHub Actions security workflow, report artifacts, README/AGENT_CHALLENGE, F-06/F-07 | `.github/workflows/security-review.yml`, `docs/agent-evaluation.md`, `F-06.md`, `F-07.md` |
| 6 | F-08/F-09, prioritization, final report/checklist, submission responsibility | `F-08.md`, `F-09.md`, `docs/prioritization.md`, `docs/final-report.md` |

## Questions every member should be able to answer

1. What are the main assets: account records, sessions, roles, flags/flag hashes, challenges, submissions, scores, invite codes, uploaded files, and announcements?
2. Who are the four actors and what may each role do?
3. What does each trust boundary separate, and which data crosses it?
4. What is the difference between SQL injection, server-side template injection, and browser-side cross-site scripting?
5. Why does the `{{7*7}}` capture prove Jinja evaluation but not arbitrary code execution?
6. Why are SQL placeholders required even for a read-only Search query?
7. Why must the team activity endpoint check membership on the server and omit submitted flag text?
8. Why does the API use an explicit field allow-list rather than returning a complete database row?
9. Why does a test need to fail on the vulnerable code and pass after remediation?
10. What can the automated security agent miss, and why is a human reviewer still required?

## Member 6's own explanation

- F-08: the old helper compiled already-concatenated HTML as a Jinja template; the fix uses static templates and escaped context data.
- F-09: the old search query interpolated `q`; the fix binds query parameters, limits input length, and caps results.
- Do not say SSTI was proven to yield RCE; the existing evidence only evaluates a harmless expression.
- The prioritization ranks the vulnerable baseline, while the status column records fixes/PRs.
- The final report and submission remain provisional until CI, reviews, the Q&A, TA clarification, and single-submission confirmation are complete.

## Completion tracking and final submission

- **Q&A status:** this guide is prepared, but the team session is not yet recorded as completed. Every member must complete the 10-minute stage explanation and answer questions from members covering other stages. Record the completed session in the team chat.
- **Final submission owner:** Member 6 is responsible for the team's final submission and must submit **once only**. Before uploading, confirm in the team chat that no other member will submit a duplicate copy. The guide itself is preparation material, not evidence that the Q&A or submission has happened.
