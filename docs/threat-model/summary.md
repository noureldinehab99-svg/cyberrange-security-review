# CyberRange Product Security Review — Level 1 DFD Summary

## 1. Scope and model baseline

This Level 1 Data Flow Diagram describes the CyberRange Flask CTF platform as implemented on the repository's `main` branch after Member 1's M1 changes. The model baseline recorded for this review is commit `f55378d` (`origin/main`). Keep the `.tm4` model and exported DFD image associated with this same baseline.

The DFD is intentionally a Level 1 overview: it groups related routes into nine application processes and shows the principal external entities, data stores, data flows, and trust boundaries. The route-by-route details belong in `docs/01-inventory.md` / `elements.txt`; this summary records the architectural behavior and security-relevant observations.

## 2. External entities

- **Anonymous Visitor:** A person who has not authenticated. Can register and log in. The root route redirects anonymous visitors to the login page. The logout route can also be called without authentication.

- **Player:** An authenticated user with the `player` account role. Players can use routes protected only by `login_required`.

- **Author:** An authenticated user with the `author` account role. Authors can use normal authenticated routes and the management routes.

- **Admin:** An authenticated user with the `admin` account role. Admins can use normal authenticated routes and the management routes.

The application uses `login_required` on most routes, which checks only whether `session["user_id"]` exists. It does not restrict access to a particular role. The Manage routes are protected by `role_required("admin", "author")`.

## 3. Processes

1. **Authentication:** `/register`, `/login`, `/logout`, `/`. Creates accounts, verifies credentials, establishes/clears login state, and redirects visitors.

2. **Challenges:** `/dashboard`, `/competition/<cid>`, `/challenge/<id>`. Displays dashboard, competitions, challenge listings, and challenge details.

3. **Submissions:** `/submit/<challenge_id>`. Checks a submitted flag, records the attempt, and creates a solve record for a correct flag.

4. **Teams:** `/leaderboard/<cid>`, `/team/<team_id>`, `/team/join`. Displays leaderboard/team information and processes team joins.

5. **Profile:** `/profile`. Displays and updates the authenticated user's email and role value.

6. **Files:** `/challenge-file/<path:filename>`. Retrieves a requested challenge file from the uploads directory.

7. **Search:** `/search`. Searches challenge titles and categories using the supplied query.

8. **Manage:** `/manage`, `/manage/new`, `/manage/announcement`. Allows Authors and Admins to view challenges, create challenges, upload challenge files, and publish announcements.

9. **API:** `/api/me`, `/api/challenge/<cid>`, `/api/team/<tid>/activity`. Returns account, challenge, and team activity information as JSON.

## 4. Data stores

- **SQLite database:** `instance/cyberrange.sqlite`. Contains the `users`, `teams`, `members`, `competitions`, `challenges`, `submissions`, `solves`, and `announcements` tables.

- **Uploads folder:** `instance/uploads`. Stores uploaded challenge files. Files are saved by the Manage process and retrieved by the Files process.

Important database fields/assets include user password hashes and roles; team invite codes (stored as plaintext in `teams.invite_code`); challenge flag hashes, hints, publication status and file references; submitted flag values; solve/score records; and announcement content. Submitted flags are stored in the `submissions.submitted_flag` column as plaintext (truncated to 250 characters by the route).

## 5. Trust boundaries

The TMT model contains five named boundary boxes. The names below match the model: **Browser**, **Flask**, **SQLite**, **File System**, and **Role-Based Authorization Boundary**.

1. **Browser:** Contains the external entities Anonymous Visitor, Player, Author, and Admin. Requests, form values, query strings, URL identifiers, uploaded files, and session cookies originate in this zone and are untrusted when they cross into Flask.
2. **Flask:** Contains the nine application processes: Authentication, Challenges, Submissions, Teams, Profile, Files, Search, Manage, and API. It is the application-processing zone between the browser-facing actors and the data stores. Browser-to-Flask data flows cross the Browser/Flask trust boundary.
3. **SQLite:** Contains the `instance/cyberrange.sqlite` data store. Queries and records exchanged between Flask processes and SQLite cross the Flask/SQLite trust boundary.
4. **File System:** Contains the `instance/uploads` data store. File reads and uploads exchanged between Flask and this folder cross the Flask/File System trust boundary. Client-provided filenames and file contents must be treated as untrusted.
5. **Role-Based Authorization Boundary:** Nested around the Manage process inside the Flask zone. The Manage routes permit database roles `admin` and `author`; a Player should receive HTTP 403. This is an application authorization boundary, not a separate network connection. F-03 demonstrates that a Player can change their own database role through Profile and then pass this check.

## 6. Authentication and session behavior

- Registration accepts `username`, `email`, and `password`. The password is hashed before it is inserted into `users`; the database default assigns the new account role `player`. Registration sets `session["user_id"]` and redirects to the dashboard.

- Login accepts an `identity` value (username or email) and a password. The current M1 code uses a parameterized SQL query to find the account and verifies the stored password hash. On success it sets `session["user_id"]` and `session["role"]`.

- Flask's `SECRET_KEY` is read from the `SECRET_KEY` environment variable. The application raises a `RuntimeError` if the variable is missing. This is the M1 remediation for the former hardcoded secret (F-02).

- Flask's default session is a signed client-side cookie; the DFD therefore shows session cookies in browser-to-Flask flows rather than a separate server-side session database.

- `login_required` checks `session["user_id"]`. `role_required` also checks for a user ID, then retrieves the current role from SQLite and compares it with the allowed roles.

- Logout removes `session["user_id"]` and redirects to `/login`. It does not explicitly remove `session["role"]`; therefore, describe it as removing the authentication identifier, not as clearing the entire session.

- The root route redirects to `/login` if no user ID is present and `/dashboard` otherwise.

## 7. Process behavior and security-relevant observations

### Challenges

- The dashboard reads competitions and announcements.

- The competition route retrieves the competition and all its challenges by competition ID.

- The individual challenge route retrieves the complete challenge row by challenge ID but renders selected fields in the HTML page: title, category, points, description, hint, and file reference. Do not claim that the ordinary challenge HTML page sends `flag_hash` to the browser; the API endpoint does expose it.

- The competition query does not filter on `is_published`, and the individual challenge route does not check publication status. An authenticated user can therefore request unpublished challenges by listing or direct challenge ID.

- Challenge descriptions are rendered with `|safe`, so stored HTML in challenge descriptions is not escaped at that output point.

### Submissions

- `/submit/<challenge_id>` first looks up the challenge, then checks whether the current user belongs to a team.

- **Precondition:** If no team membership is found, the route flashes “Join a team first.” and redirects back to the challenge before inserting a submission or solve record.

- If the user belongs to a team, the route checks the submitted flag against the stored `flag_hash` and inserts a submission record. The supplied flag is stored in plaintext in `submitted_flag`, truncated to 250 characters. If correct, a solve record is also inserted and points are awarded.

- The route has no explicit flag-guess rate limit and does not check for an existing solve before inserting another solve record. These are business-logic issues to assess and validate as separate findings if selected.

- The route uses `login_required`, not a Player-only role check; the code technically allows any authenticated role to reach it, provided the account belongs to a team.

### Teams

- Team detail and team activity are looked up by a supplied team ID. The normal team-detail route does not verify that the requester belongs to that team.

- `/team/join` accepts a team ID and invite code, checks that the code matches the stored team invite code, and then inserts membership with `INSERT OR IGNORE`.

- The leaderboard route accepts a competition ID (`cid`) but its SQL query does not use that value; it computes scores across all teams.

### Profile — F-03

- The GET `/profile` handler retrieves the current user's account row, but the rendered form displays only **email** and **role preference**. The form does not display username.

- The POST handler accepts an email and a `role` value. When `role` is present, it updates the user's actual `users.role` field without checking whether the user is authorized to change account roles. This is the privilege-escalation issue F-03.

- Local verification: Maya was able to change her role from `player` to `admin` and then gained access to Manage functionality. The user subsequently restored Maya's role to `player` and confirmed the local database value.

- The normal profile update confirmation is a flash message followed by a redirect to `/profile`.

### Files and uploads

- `/challenge-file/<path:filename>` joins the supplied path to the uploads directory and sends the file if the resulting path exists. The code does not check that the resolved path remains contained within `instance/uploads`. Treat path traversal as a **potential** issue until reproduced with a controlled local test.

- In `/manage/new`, when a file is provided, the code takes `f.filename` directly from the client and passes it to `os.path.join(UPLOAD_FOLDER, filename)` and `f.save(...)`. It does not sanitize the filename before saving it. The file is saved **before** the challenge database insert. This is an upload-abuse / potential path-manipulation observation; validate impact before describing it as a confirmed exploit.

- The upload flow is conditional: it only occurs when a file is present in the challenge creation form.

### Search

- `/search` uses the query string parameter `q` to construct SQL with an f-string. User input is interpolated directly into the SQL statement, so this is a code-confirmed SQL injection risk.

- The route also concatenates `q` into an HTML body string, including the search input's `value` attribute. The `page()` helper calls `render_template_string(body, **kwargs)` on that constructed body. This creates a **server-side Jinja template injection (SSTI) issue** in addition to the separate SQL injection risk.

- **Local verification completed by Member 2:** submitting the harmless expression `{{7*7}}` in the search query caused the page to display `49`. This confirms that user-controlled search input is evaluated as a Jinja template on the server. The test was performed against the local application at `127.0.0.1`; retain a screenshot or other reproducible evidence in the finding. This confirms template evaluation, but does not by itself demonstrate or justify testing more dangerous template payloads. Evidence note: `docs/findings/evidence/M2-local-verification-notes.md`, entry E-06. Use a screenshot as additional evidence if one was saved.

- The search query `q` is also inserted into the generated HTML body, including the search input's `value` attribute. Because `page()` passes that constructed body to `render_template_string()`, this is part of the same SSTI issue described above; it is not a separate, vague HTML-escaping observation.

### Manage and authorization

- `/manage`, `/manage/new`, and `/manage/announcement` use `role_required("admin", "author")`.

- The decorator checks the session user ID, queries the user's current `role` from SQLite, and returns HTTP 403 if the role is not `admin` or `author`.

- Thus normal Players are denied management access. However, F-03 allows a Player to change their own database role through `/profile`; the next Manage request then sees the changed database role and may authorize the user.

- `/manage/new` hashes the challenge flag before storing it in SQLite and stores challenge metadata, hint, filename, and publication status. File storage happens before the challenge row is inserted.

- `/manage/announcement` inserts the current user's ID, title, and body into the announcements table.

### API

- `/api/me` selects and returns only `id`, `username`, `email`, and `role` for the logged-in user.

- `/api/challenge/<cid>` executes `SELECT *` and returns the complete challenge row as JSON, including `flag_hash` and `hint`.

- `/api/team/<tid>/activity` returns submission IDs, usernames, submitted flags, correctness, and timestamps for the supplied team ID. It does not check whether the requesting user is a member of that team.

- The API routes require login but do not apply additional role or object-level authorization checks for the challenge/team being requested.

## 8. M1 fixes and current-main status

- **F-01 — Login SQL injection:** The login lookup now uses a parameterized query. Record this threat as mitigated by M1 in the current code, while retaining the original vulnerable version and before/after evidence in the finding documentation.

- **F-02 — Hardcoded Flask secret:** The application now requires `SECRET_KEY` from the environment and refuses to start if it is missing. Record this as mitigated by M1 in the current code, while retaining original and fixed evidence.

- The DFD models current `main`; it should not represent F-01 or F-02 as still exploitable in the current login/configuration implementation.

## 9. Local test observations versus source-code observations

### Locally observed

These are observations from running the application and testing the demo accounts. The supporting written record is `docs/findings/evidence/M2-local-verification-notes.md` (entries E-01 through E-05). The note records the project member's reported local results; it is not an independent execution by the document author.

**Account: admin** (evidence note E-01)

- Dashboard loads.
- Profile role field is editable.
- Can access `/manage` and create a challenge.
- `/api/me` reports role = `admin`.

**Account: maya** (initial role: `player`; evidence notes E-02 and E-03)

- Dashboard loads.
- Profile role field is editable.
- Before changing the role: `/manage` is forbidden and challenge creation is denied.
- Before changing the role: `/api/me` reports role = `player`.
- After changing her role to `admin` through `/profile`: access to management and challenge creation is granted.
- After the test: Maya's role was changed back to `player`.

**Account: omar** (initial role: `player`; evidence note E-04)

- Dashboard loads.
- Profile role field is editable.
- `/manage` is denied and challenge creation is denied while the role remains `player`.
- `/api/me` reports role = `player`.

**Account: sara** (initial role: `author`; evidence note E-05)

- Dashboard loads.
- Profile role field is editable.
- Can access `/manage` and create a challenge.
- `/api/me` reports role = `author`.

**Interpretation**

- These are local runtime observations reported by the project member, not conclusions inferred solely from reading `app.py`.
- Maya gaining management access after changing her own role demonstrates the F-03 privilege-escalation path.
- The behavior is what the vulnerable implementation currently permits; it is not the intended secure authorization behavior.
- Maya's role is recorded as restored to `player`.

### Code-derived observations (not automatically reproduced)

- Unpublished challenges are not filtered from the competition list or blocked by the individual challenge route.

- Search SQL uses direct string interpolation.

- Search input is included in a constructed body string that is passed through `render_template_string`. This is the code path for the SSTI issue; the local expression test and its result are recorded in Section 7 and evidence note E-06.

- The upload code uses client-provided `f.filename` directly and saves the file before the database insert.

- The download route has no path containment check.

- The challenge API returns the full challenge row, including `flag_hash` and `hint`.

- Team activity API has no team-membership check.

- Logout removes `user_id` but not other session keys.


## Stage 6 output-rendering and search findings

The Stage 6 findings are linked in the TMT review:
- **F-08 — template injection / unsafe HTML rendering:** TMT Search input validation and execution-flow rows, and Manage stored-content rows. The recorded `{{7*7}}` test establishes Jinja expression evaluation only; it does not establish RCE.
- **F-09 — SQL injection in challenge search:** the Search input-validation row. The original query concatenates `q` into SQL; the F-09 regression test checks that SQL metacharacters are treated as search text.
- **F-08/F-09 scope:** see `docs/findings/F-08.md` and `docs/findings/F-09.md` for roles, preconditions, assets, impact, remediation, and evidence status.
