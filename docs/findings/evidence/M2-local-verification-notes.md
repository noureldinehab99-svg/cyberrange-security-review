# M2 Local Verification Notes

**Project:** CyberRange Product Security Review  
**Evidence owner:** Member 2  
**Application under test:** Local development instance at `127.0.0.1`  
**Purpose:** Written evidence record for the local observations summarized in `docs/threat-model/summary.md`.

> **Provenance:** This note records the results Member 2 reported after running the local application. The assistant did not independently execute these tests or capture the user's browser/database. Attach original screenshots or terminal captures alongside this note if available. Do not describe this note as a screenshot or independent verification.

## E-01 — Admin account

- Dashboard loaded.
- Profile role field was editable.
- Admin could access `/manage` and create a challenge.
- `/api/me` reported `role = admin`.

## E-02 — Maya before and after role modification

**Initial role:** `player`

- Dashboard loaded and the profile role field was editable.
- Before the role change, `/manage` was forbidden and challenge creation was denied.
- Before the role change, `/api/me` reported `role = player`.
- Maya changed her role to `admin` through `/profile`.
- After the change, access to management and challenge creation was granted.

**Result:** This is the reported local reproduction of F-03, self-service privilege escalation.

## E-03 — Maya role restoration

- After the test, Maya's role was changed back to `player`.
- Member 2 ran a local SQLite query for Maya's username and reported the output `('maya', 'player')`.

## E-04 — Omar account

- Dashboard loaded.
- Profile role field was editable.
- `/manage` and challenge creation were denied while the role remained `player`.
- `/api/me` reported `role = player`.

## E-05 — Sara account

- Dashboard loaded.
- Profile role field was editable.
- Sara could access `/manage` and create a challenge.
- `/api/me` reported `role = author`.

## E-06 — Search template evaluation test

- Submitted the harmless Jinja expression `{{7*7}}` through the local Search query.
- The page displayed `49`.
- This confirms that user-controlled Search input was evaluated as a Jinja template by the server in the tested local instance.
- This test demonstrates template expression evaluation; it does not demonstrate remote code execution.
- Account used: maya
- Maya's role at the time of the search: player
- URL used: http://127.0.0.1:5000/search?q=%7B%7B7*7%7D%7D
- Screenshot: ./E-06-search-ssti-49.png

## Evidence attachments

- E-01: `./E-01-admin-access.png`
- E-02: `./F-03/F-03-before.png` and `./F-03/F-03-after.png`
- E-03: `./F-03/F-03-restored.png`
- E-04: `./E-04-omar-player-access.png`
- E-05: `./E-05-sara-author-access.png`
- E-06: `./E-06-search-ssti-49.png`

F-01 and F-02 evidence is in `./F-01/` and `./F-02/`, and is documented in their finding files, not here.
