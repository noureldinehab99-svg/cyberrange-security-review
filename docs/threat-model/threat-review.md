# Threat review

## Scope and method

This review groups the Microsoft Threat Modeling Tool export by **exact threat title**. The supplied export contains **971 generated entries** grouped into **162 distinct titles**. The count in parentheses in the Element(s) column shows how many TMT entries were consolidated into that row; singleton groups are explicitly marked as **(1 TMT entry)**. Repeated entries are grouped so that each title is reviewed once; all distinct interactions for each title are preserved in the interaction register after the main table.

The reviewed implementation is the M1 baseline at commit f55378d (the origin/main snapshot used for this threat-model export), rather than the later main branch after subsequent finding remediations. The line references below use that baseline's app.py and its 1-based line numbers. This baseline includes the M1 login-query and SECRET_KEY changes; it predates the later F-03–F-07 remediations and the F-08/F-09 changes.

**Status meanings:**
- **Accepted** — the current code contains the described behavior or a plausible code-level path. Conditional and not-yet-reproduced outcomes are stated explicitly.
- **Rejected** — the current code contains a specific control that blocks the threat as described for the grouped elements.
- **Not applicable** — the generated scenario does not fit the modeled element or describes a generic failure that is not a separate application-level weakness in this flow.

A status is assigned to the grouped title. Where a group includes several elements, the justification identifies the subset that makes the threat applicable or explains why the same reasoning applies to all listed elements. The `Linked finding` column is intentionally blank for Stage 6.

**Current status totals:** 43 accepted, 4 rejected, 115 not applicable (162 groups; 971 TMT entries).

**Count reconciliation:** The explicit counts in the main table sum to 971. The per-title counts in the interaction register also sum to 971. All 162 titles from the supplied TMT export are represented in both sections.

## Threat table

| # | Threat (title) | STRIDE category | Element(s) | Status | Justification | Evidence (`app.py` line) | Linked finding |
|---:|---|---|---|---|---|---|---|
| 1 | Spoofing the Anonymous Visitor External Entity | Spoofing | Anonymous Visitor (2 TMT entries) | Not applicable | The Anonymous Visitor is intentionally the unauthenticated state used before registration or login. There is no anonymous account or anonymous privilege to impersonate; authentication happens only after the submitted identity/password is checked. The threat title does not identify a separate authenticated identity that an attacker could spoof at this stage. | app.py:L119-L137; app.py:L139-L155 |  |
| 2 | Elevation Using Impersonation | Elevation Of Privilege | Authentication; Anonymous Visitor; Player; Author; Admin; Challenges; Submissions; Teams; Profile; Files; Search; Manage; API (54 TMT entries) | Not applicable | The generated matches treat a Flask route handler as though it were an independent security principal that can impersonate the browser actor. These route groups are functions in one Flask application, not separate processes or services with their own identities. The actual role escalation is caused by the Profile handler writing a client-supplied role to the user row and the Manage decorator trusting that database value; it is a separate authorization flaw, not process impersonation. | app.py:L92-L107; app.py:L111-L113 |  |
| 3 | Spoofing the Player External Entity | Spoofing | Player (16 TMT entries) | Accepted | Player requests are identified by the signed Flask session cookie, which carries the authenticated user ID (and role is placed in the session at login). A valid stolen cookie can be replayed as that account. The application code does not enable TLS or the Secure cookie attribute; the development runner is HTTP on loopback, so exposure on a real deployment depends on whether an external proxy enforces HTTPS. This is a conditional session-replay risk for Player, not evidence that the password check itself is bypassed. | app.py:L7-L9; app.py:L92-L99; app.py:L139-L155 |  |
| 4 | Spoofing the Author External Entity | Spoofing | Author (18 TMT entries) | Accepted | Author requests are identified by the signed Flask session cookie, which carries the authenticated user ID (and role is placed in the session at login). A valid stolen cookie can be replayed as that account. The application code does not enable TLS or the Secure cookie attribute; the development runner is HTTP on loopback, so exposure on a real deployment depends on whether an external proxy enforces HTTPS. This is a conditional session-replay risk for Author, not evidence that the password check itself is bypassed. | app.py:L7-L9; app.py:L92-L99; app.py:L139-L155; app.py:L100-L107 |  |
| 5 | Spoofing the Admin External Entity | Spoofing | Admin (18 TMT entries) | Accepted | Admin requests are identified by the signed Flask session cookie, which carries the authenticated user ID (and role is placed in the session at login). A valid stolen cookie can be replayed as that account. The application code does not enable TLS or the Secure cookie attribute; the development runner is HTTP on loopback, so exposure on a real deployment depends on whether an external proxy enforces HTTPS. This is a conditional session-replay risk for Admin, not evidence that the password check itself is bypassed. | app.py:L7-L9; app.py:L92-L99; app.py:L139-L155; app.py:L100-L107 |  |
| 6 | Spoofing of Destination Data Store SQLite DB | Spoofing | SQLite DB (17 TMT entries) | Not applicable | SQLite is an embedded database opened by the Flask process using the configured local database path. It is not a remote database endpoint with a separate identity that can be impersonated as the destination of a network flow. An attacker who can replace or modify the local database file presents a host-filesystem tampering/corruption threat, not database-endpoint spoofing. | app.py:L31-L47; app.py:L49-L58 |  |
| 7 | Potential Excessive Resource Consumption for Authentication or SQLite DB | Denial Of Service | Authentication; SQLite DB (2 TMT entries) | Accepted | Registration performs password hashing before inserting an account, and login performs a database lookup followed by password-hash verification. Neither route applies request throttling, per-account lockout, or an application-level cap on submitted field lengths. Repeated registration/login attempts can therefore consume CPU and database work. The SQLite connection has a 10-second lock timeout, but that does not rate-limit requests or password hashing. | app.py:L119-L137; app.py:L139-L155; app.py:L49-L58 |  |
| 8 | Spoofing of Source Data Store SQLite DB | Spoofing | SQLite DB (12 TMT entries) | Not applicable | SQLite is an embedded database opened by the Flask process using the configured local database path. It is not a remote database endpoint with a separate identity that can be impersonated as the source of a network flow. An attacker who can replace or modify the local database file presents a host-filesystem tampering/corruption threat, not database-endpoint spoofing. | app.py:L31-L47; app.py:L49-L58 |  |
| 9 | Weak Access Control for a Resource | Information Disclosure | SQLite DB; Uploads Folder data returned by Authentication, Challenges, Teams, Profile, Files, Search, Manage and API (13 TMT entries) | Accepted | The grouped database/file outputs are not all equally sensitive, but several concrete resources are exposed without resource-level authorization: the challenge API returns the complete challenge row including `flag_hash` and `hint`; the team activity API returns submitted flag values without checking team membership; `/team/<id>` returns another team’s member details to any logged-in user; and unpublished challenges are listed/served without a publication check. Other current-user or ordinary public display records are individually expected. The group is accepted because the affected elements include these verified disclosure paths. | app.py:L173-L182; app.py:L184-L193; app.py:L222-L228; app.py:L307-L310; app.py:L312-L318 |  |
| 10 | Potential Excessive Resource Consumption for Challenges or SQLite DB | Denial Of Service | Challenges; SQLite DB (1 TMT entry) | Accepted | The dashboard and competition handlers fetch all competition, announcement, or challenge rows and build the page in memory. There is no pagination or result limit in these queries. As the content grows, repeated requests can increase database work and response-rendering cost; SQLite has a connection timeout but no application-level request throttling. | app.py:L163-L171; app.py:L173-L182; app.py:L184-L193; app.py:L49-L58 |  |
| 11 | Potential Excessive Resource Consumption for Submissions or SQLite DB | Denial Of Service | Submissions; SQLite DB (2 TMT entries) | Accepted | Every eligible submission performs challenge and team-membership lookups, verifies the submitted flag hash, and inserts a submission row; a correct flag also inserts a solve row. The user must first belong to a team, but there is no rate limit or guessing cooldown after that check. Repeated guesses can therefore consume hash-verification and database-write resources. | app.py:L195-L212; app.py:L49-L58 |  |
| 12 | Potential Excessive Resource Consumption for Teams or SQLite DB | Denial Of Service | Teams; SQLite DB (2 TMT entries) | Accepted | Team and leaderboard routes perform database reads, and leaderboard/team-detail queries have no pagination or request throttling. Joining a team also performs lookups and a membership write after checking the invite code. Repeated authenticated requests can consume database work; the code does not impose per-user limits. | app.py:L214-L220; app.py:L222-L228; app.py:L230-L236; app.py:L49-L58 |  |
| 13 | Potential Excessive Resource Consumption for Profile or SQLite DB | Denial Of Service | Profile; SQLite DB (2 TMT entries) | Accepted | Profile GET performs a user lookup, while POST performs one or two user-row updates and commits them. There is no request throttling or account-level limit on repeated profile submissions. Each request is relatively small, so this is a lower-complexity availability concern than the unbounded search, uploads, or activity endpoints, but the route has no application-level rate control. | app.py:L239-L247; app.py:L49-L58 |  |
| 14 | Spoofing of Destination Data Store Uploads Folder | Spoofing | Uploads Folder (2 TMT entries) | Not applicable | The Uploads Folder is a local directory configured under the application instance path, not a remote file service with a separate identity to authenticate as the destination of a network flow. Unsafe filenames, traversal, overwrite, or file replacement are filesystem tampering/access-control issues and are recorded separately; they do not make the directory a spoofable service endpoint. | app.py:L7-L10; app.py:L251-L256; app.py:L274-L292 |  |
| 15 | Potential Excessive Resource Consumption for Files or Uploads Folder | Denial Of Service | Files; Uploads Folder (1 TMT entry) | Accepted | This TMT group is attached to the Files download/read flow: the handler joins the requested path to the uploads directory and passes the resulting file to `send_file`. The route has no per-user download throttle or limit on the size of a requested file. Repeated downloads of large files can consume disk I/O and response bandwidth. This group does not include the Manage upload operation, so upload-size and disk-exhaustion risks are assessed separately. | app.py:L7-L10; app.py:L251-L256; app.py:L274-L292 |  |
| 16 | Spoofing of Source Data Store Uploads Folder | Spoofing | Uploads Folder (1 TMT entry) | Not applicable | The Uploads Folder is a local directory configured under the application instance path, not a remote file service with a separate identity to authenticate as the source of a network flow. Unsafe filenames, traversal, overwrite, or file replacement are filesystem tampering/access-control issues and are recorded separately; they do not make the directory a spoofable service endpoint. | app.py:L7-L10; app.py:L251-L256; app.py:L274-L292 |  |
| 17 | Potential Excessive Resource Consumption for Search or SQLite DB | Denial Of Service | Search; SQLite DB (1 TMT entry) | Accepted | Search accepts an unbounded query string, builds a LIKE query using that value, fetches every match, and renders the results without pagination. There is no request throttling or query/result limit. Repeated broad queries can therefore consume SQLite and template-rendering resources; the string interpolation is also a separate injection issue. | app.py:L258-L265; app.py:L49-L58 | F-09 |
| 18 | Potential Excessive Resource Consumption for Manage or SQLite DB | Denial Of Service | Manage; SQLite DB (4 TMT entries) | Accepted | The listed Manage/SQLite interactions are role verification, reading the challenge list, inserting a challenge row, and inserting an announcement row. The challenge list has no pagination, and these management operations have no request throttling. Repeated listing or content-creation requests can consume database and rendering resources. The uploaded-file flow is not part of this TMT group and is assessed separately. | app.py:L100-L107; app.py:L267-L272; app.py:L274-L292; app.py:L294-L299; app.py:L49-L58 |  |
| 19 | Potential Lack of Input Validation for Authentication | Tampering | Authentication (5 TMT entries) | Accepted | Registration checks only that the username has at least three characters and the password at least eight. It does not validate email format or cap field lengths, and login accepts an identity string without a length limit. The login SQL is parameterized, which prevents this specific input from changing the query structure, but the form validation remains incomplete. | app.py:L119-L137; app.py:L139-L155; app.py:L157-L160 |  |
| 20 | Spoofing the Authentication Process | Spoofing | Authentication (9 TMT entries) | Not applicable | Authentication is a route group inside the same Flask application, not a separate operating-system process or network service with an independently authenticated identity. The code invokes the function through Flask routing and does not establish process-to-process trust for this element. A malicious request or unsafe input would be an input-validation/authorization issue, not spoofing the process itself. | app.py:L92-L99; app.py:L119-L155 |  |
| 21 | Potential Excessive Resource Consumption for Manage or Uploads Folder | Denial Of Service | Manage; Uploads Folder (1 TMT entry) | Accepted | This group covers the uploaded-file flow in `/manage/new`. The handler accepts the uploaded file and saves it to the uploads directory without an application-level maximum size, per-user quota, or upload rate limit. Repeated or very large uploads can fill the instance storage and consume disk I/O. This group does not represent file downloads. | app.py:L7-L10; app.py:L251-L256; app.py:L274-L292 |  |
| 22 | Potential Excessive Resource Consumption for API or SQLite DB | Denial Of Service | API; SQLite DB (3 TMT entries) | Accepted | The team-activity API fetches all matching submission rows and serializes them into one JSON response; it has no pagination or result cap. The other API routes also perform database lookups without throttling. A large team history or repeated requests can consume database, memory, and response bandwidth. | app.py:L301-L305; app.py:L307-L310; app.py:L312-L318; app.py:L49-L58 |  |
| 23 | Potential Data Repudiation by Authentication | Repudiation | Authentication (7 TMT entries) | Accepted | The users table records the account created, but the application does not write an audit trail for successful/failed logins, logout events, or the source and time of authentication requests. The current account row alone cannot reconstruct those events. A user could dispute a login/logout event because there is no corresponding audit record. | app.py:L119-L137; app.py:L139-L155; app.py:L157-L160 |  |
| 24 | Data Flow Sniffing | Information Disclosure | 73 data-flow elements (browser/Flask requests and responses; SQLite and uploads interactions) (73 TMT entries) | Accepted | The application code does not configure HTTPS/TLS for the browser-facing service, and the development runner uses Flask’s HTTP server on loopback. If the application is exposed through plaintext HTTP, login credentials and signed session cookies can be observed in transit and replayed; other returned data may also be read. The 73 grouped matches include local SQLite/filesystem transfers as well as browser flows, so the sniffing concern applies to the browser-facing subset; local store operations are not network-sniffed in the same way. Production TLS termination is outside app.py and must be checked separately. | app.py:L7-L9; app.py:L139-L155; app.py:L320-L322 |  |
| 25 | Potential Process Crash or Stop for Authentication | Denial Of Service | Authentication (7 TMT entries) | Accepted | The Authentication process performs synchronous work with no route-specific recovery for the relevant failure. Registration and login perform password-hash work and database operations on unbounded user-supplied strings, with no throttling or route-level recovery around all failures. This makes request failure/process unavailability a plausible availability concern. | app.py:L119-L137; app.py:L139-L155; app.py:L157-L160; app.py:L49-L58 |  |
| 26 | Data Flow Register (username, email, password) Is Potentially Interrupted | Denial Of Service | Data flow: Register (username, email, password) (1 TMT entry) | Not applicable | If this registration POST is stopped before Flask receives it, the validation and INSERT do not run, so no half-created account is left by this request. The user can submit the form again; this is a generic HTTP availability event rather than a registration-specific data-integrity defect. | app.py:L119-L137 |  |
| 27 | Authentication May be Subject to Elevation of Privilege Using Remote Code Execution | Elevation Of Privilege | Authentication (7 TMT entries) | Not applicable | The Authentication routes process identifiers, ordinary form values, database rows, or file contents; the reviewed handler does not call `eval`, `exec`, a shell, or a dynamic code loader. For this element the TMT RCE scenario is not supported by the implementation. Any separate output-injection or path-handling issue is recorded under its own threat rather than described as proven RCE. | app.py:L119-L155 |  |
| 28 | Elevation by Changing the Execution Flow in Authentication | Elevation Of Privilege | Authentication (7 TMT entries) | Not applicable | Registration inserts a new account without accepting a role field, so SQLite supplies the default `player` role. Login uses a parameterized lookup and verifies the stored password hash. The client-controlled inputs in these routes do not select a privileged execution path; the old login SQL injection was corrected by M1. | app.py:L119-L155 |  |
| 29 | Spoofing of the Anonymous Visitor External Destination Entity | Spoofing | Anonymous Visitor (2 TMT entries) | Not applicable | The Anonymous Visitor is the client that initiated the HTTP request. The route returns its response to that same request context; app.py does not accept a separate destination identity or forward this response to an attacker-selected recipient. Spoofing a distinct destination entity is therefore not represented by this flow. | app.py:L119-L137; app.py:L139-L155 |  |
| 30 | External Entity Anonymous Visitor Potentially Denies Receiving Data | Repudiation | Anonymous Visitor (2 TMT entries) | Not applicable | The Anonymous Visitor receives an ordinary HTTP page, JSON body, or redirect. The application does not implement a delivery receipt or acknowledgement protocol for this response, so it has no application-level evidence proving that the browser displayed or retained it. This is a generic receiver-repudiation scenario rather than a specific control failure in the endpoint. | app.py:L119-L137; app.py:L139-L155 |  |
| 31 | Data Flow Registration form/result (success, error, redirect, session) Is Potentially Interrupted | Denial Of Service | Data flow: Registration form/result (success, error, redirect, session) (1 TMT entry) | Not applicable | The registration response carries the result and, after a successful insert, the session cookie. If the response is lost after the commit, the account can already exist while the browser has not received its authenticated cookie; a retry may then hit the username/email uniqueness constraint and show the generic registration failure. | app.py:L119-L137 |  |
| 32 | Data Flow Logout request (session cookie) Is Potentially Interrupted | Denial Of Service | Data flow: Logout request (session cookie) (3 TMT entries) | Not applicable | The logout handler only clears the session after the GET reaches Flask. If the request never arrives, `session.pop('user_id', None)` is never executed and the browser remains authenticated; the three actor-specific copies have the same effect for Player, Author, and Admin. | app.py:L157-L160 |  |
| 33 | Spoofing of the Player External Destination Entity | Spoofing | Player (16 TMT entries) | Not applicable | The Player is the client that initiated the HTTP request. The route returns its response to that same request context; app.py does not accept a separate destination identity or forward this response to an attacker-selected recipient. Spoofing a distinct destination entity is therefore not represented by this flow. | app.py:L139-L155; app.py:L163-L171; app.py:L173-L182; app.py:L184-L193 |  |
| 34 | External Entity Player Potentially Denies Receiving Data | Repudiation | Player (16 TMT entries) | Not applicable | The Player receives an ordinary HTTP page, JSON body, or redirect. The application does not implement a delivery receipt or acknowledgement protocol for this response, so it has no application-level evidence proving that the browser displayed or retained it. This is a generic receiver-repudiation scenario rather than a specific control failure in the endpoint. | app.py:L139-L155; app.py:L163-L171; app.py:L173-L182; app.py:L184-L193 |  |
| 35 | Data Flow Logout result (login redirect, updated session cookie) Is Potentially Interrupted | Denial Of Service | Data flow: Logout result (login redirect, updated session cookie) (3 TMT entries) | Not applicable | The logout handler clears `user_id` and Flask returns a redirect with the updated signed session cookie. If that response is lost, the browser may retain its old cookie; because the app has no server-side session revocation list, this response-loss case matters more than a simple missing redirect. | app.py:L157-L160 |  |
| 36 | Spoofing of the Author External Destination Entity | Spoofing | Author (18 TMT entries) | Not applicable | The Author is the client that initiated the HTTP request. The route returns its response to that same request context; app.py does not accept a separate destination identity or forward this response to an attacker-selected recipient. Spoofing a distinct destination entity is therefore not represented by this flow. | app.py:L139-L155; app.py:L163-L171; app.py:L173-L182; app.py:L184-L193 |  |
| 37 | External Entity Author Potentially Denies Receiving Data | Repudiation | Author (18 TMT entries) | Not applicable | The Author receives an ordinary HTTP page, JSON body, or redirect. The application does not implement a delivery receipt or acknowledgement protocol for this response, so it has no application-level evidence proving that the browser displayed or retained it. This is a generic receiver-repudiation scenario rather than a specific control failure in the endpoint. | app.py:L139-L155; app.py:L163-L171; app.py:L173-L182; app.py:L184-L193 |  |
| 38 | Data Flow Login (identity, password) Is Potentially Interrupted | Denial Of Service | Data flow: Login (identity, password) (1 TMT entry) | Not applicable | A login POST that does not reach `/login` never performs the parameterized user lookup or password-hash verification, and no new authenticated session is issued. Retrying starts a fresh request; the interrupted request itself does not change the account row. | app.py:L139-L155 |  |
| 39 | Data Flow Login form/result (success, failure, redirect, session) Is Potentially Interrupted | Denial Of Service | Data flow: Login form/result (success, failure, redirect, session) (1 TMT entry) | Not applicable | This response tells the browser whether the credential check succeeded and carries the signed session cookie on success. Losing it can leave the user unaware of the result and without the cookie needed for subsequent authenticated requests, but it does not change the stored password hash or account role. | app.py:L139-L155 |  |
| 40 | Spoofing the Challenges Process | Spoofing | Challenges (11 TMT entries) | Not applicable | Challenges is a route group inside the same Flask application, not a separate operating-system process or network service with an independently authenticated identity. The code invokes the function through Flask routing and does not establish process-to-process trust for this element. A malicious request or unsafe input would be an input-validation/authorization issue, not spoofing the process itself. | app.py:L163-L171; app.py:L173-L182; app.py:L184-L193; app.py:L23-L29 |  |
| 41 | Potential Lack of Input Validation for Challenges | Tampering | Challenges (9 TMT entries) | Rejected | The client-controlled competition and challenge identifiers are parsed by Flask integer path converters, and the corresponding database lookups use bound parameters. The challenge-view routes do not accept free-form request-body fields. The lack of an `is_published` check is an authorization/publication defect, not evidence that these route identifiers are unvalidated; that issue is recorded separately. | app.py:L163-L171; app.py:L173-L182; app.py:L184-L193; app.py:L23-L29 |  |
| 42 | Potential Data Repudiation by Challenges | Repudiation | Challenges (10 TMT entries) | Not applicable | The grouped Challenges interactions are reads of dashboard, competition, and challenge content. They do not create or modify challenge state, and this process does not claim to record an action that it later denies receiving. The model has no requirement for a read-receipt log on these browsing requests, so the generated repudiation scenario does not identify a concrete state-changing action. | app.py:L163-L171; app.py:L173-L182; app.py:L184-L193; app.py:L23-L29 |  |
| 43 | Potential Process Crash or Stop for Challenges | Denial Of Service | Challenges (10 TMT entries) | Accepted | The Challenges process performs synchronous work with no route-specific recovery for the relevant failure. Dashboard and challenge routes synchronously read database rows and assemble HTML; database/rendering exceptions are not caught in these handlers and there is no pagination for growing challenge/announcement data. This makes request failure/process unavailability a plausible availability concern. | app.py:L163-L171; app.py:L173-L182; app.py:L184-L193; app.py:L23-L29 |  |
| 44 | Data Flow GET /dashboard (session cookie) Is Potentially Interrupted | Denial Of Service | Data flow: GET /dashboard (session cookie) (3 TMT entries) | Not applicable | If the dashboard GET is blocked before Flask receives it, `dashboard()` does not run its competition or announcement SELECTs and the browser receives no dashboard page. The handler is read-only, so the failed page load does not alter competition, announcement, or account data. | app.py:L163-L171 |  |
| 45 | Challenges May be Subject to Elevation of Privilege Using Remote Code Execution | Elevation Of Privilege | Challenges (10 TMT entries) | Not applicable | The Challenges routes process identifiers, ordinary form values, database rows, or file contents; the reviewed handler does not call `eval`, `exec`, a shell, or a dynamic code loader. For this element the TMT RCE scenario is not supported by the implementation. Any separate output-injection or path-handling issue is recorded under its own threat rather than described as proven RCE. | app.py:L163-L171; app.py:L173-L182; app.py:L184-L193; app.py:L23-L29 |  |
| 46 | Elevation by Changing the Execution Flow in Challenges | Elevation Of Privilege | Challenges (10 TMT entries) | Not applicable | The competition and challenge identifiers are parsed as integers and used as bound SQL parameters. The routes do not execute user-supplied code. The missing publication check and unsafe rendering of challenge descriptions are separate access-control/output-encoding issues, not evidence that the request changes server execution flow. | app.py:L163-L171; app.py:L173-L182; app.py:L184-L193; app.py:L23-L29 |  |
| 47 | Data Flow Dashboard (competitions, announcements) Is Potentially Interrupted | Denial Of Service | Data flow: Dashboard (competitions, announcements) (3 TMT entries) | Not applicable | This response is the rendered dashboard containing competition cards and announcement content. A dropped response prevents those cards and notices from appearing in that browser session, but `dashboard()` has only read the rows; the lost response cannot undo or alter them. | app.py:L163-L171 |  |
| 48 | Data Flow Competition request (competition ID, session cookie) Is Potentially Interrupted | Denial Of Service | Data flow: Competition request (competition ID, session cookie) (3 TMT entries) | Not applicable | The competition ID is only used after the GET reaches `competition(cid)`. If the request is interrupted first, the handler does not perform the competition lookup or fetch the challenge list for that attempt; it is safe to retry the read. | app.py:L173-L182 |  |
| 49 | Data Flow Competition details and challenge listing Is Potentially Interrupted | Denial Of Service | Data flow: Competition details and challenge listing (3 TMT entries) | Not applicable | The returned page contains the competition description and its challenge list. Losing this response hides the page for that request, but the route does not update challenge publication state, challenge content, or scores while rendering it. | app.py:L173-L182 |  |
| 50 | Data Flow Challenge request (challenge ID, session cookie) Is Potentially Interrupted | Denial Of Service | Data flow: Challenge request (challenge ID, session cookie) (3 TMT entries) | Not applicable | The direct challenge lookup is not made until the GET reaches `challenge(challenge_id)`. An interrupted request therefore produces no challenge-page read for that attempt; the separate issue that the route does not check `is_published` is an authorization finding, not caused by transport loss. | app.py:L184-L193 |  |
| 51 | Data Flow Challenge page data (title, category, points, description, hint, file reference) Is Potentially Interrupted | Denial Of Service | Data flow: Challenge page data (title, category, points, description, hint, file reference) (3 TMT entries) | Not applicable | This response supplies the challenge details and the file link used by the browser. If it is cut off, the user cannot read the challenge or reach its submission form from that page load; no challenge record or flag is changed by rendering the response. | app.py:L184-L193 |  |
| 52 | Spoofing the Submissions Process | Spoofing | Submissions (6 TMT entries) | Not applicable | Submissions is a route group inside the same Flask application, not a separate operating-system process or network service with an independently authenticated identity. The code invokes the function through Flask routing and does not establish process-to-process trust for this element. A malicious request or unsafe input would be an input-validation/authorization issue, not spoofing the process itself. | app.py:L195-L199; app.py:L200-L212 |  |
| 53 | Potential Lack of Input Validation for Submissions | Tampering | Submissions (3 TMT entries) | Accepted | The challenge identifier is constrained by an integer path converter and checked against the database, and the handler requires the current user to belong to a team before it writes a submission. However, the submitted flag is accepted as an arbitrary string for hash verification, with truncation applied only when storing it; there is no request-size or flag-length limit before verification. This leaves an input-size/resource validation gap, while the team-membership check is a genuine precondition. | app.py:L195-L199; app.py:L200-L212 |  |
| 54 | Potential Data Repudiation by Submissions | Repudiation | Submissions (4 TMT entries) | Rejected | Each submission is inserted with the current user ID, team ID, challenge ID, submitted flag, correctness result, and a database timestamp. The data store therefore records which account submitted which value and the outcome. This is not tamper-evident auditing, but it does provide an application-level record of the submission event that the generic process-repudiation threat says is missing. | app.py:L195-L199; app.py:L200-L212 |  |
| 55 | Potential Process Crash or Stop for Submissions | Denial Of Service | Submissions (4 TMT entries) | Accepted | The Submissions process performs synchronous work with no route-specific recovery for the relevant failure. The handler performs challenge lookup, membership lookup, password-hash verification, and one or two writes per attempt; it has no rate limit and no recovery around database/commit errors. This makes request failure/process unavailability a plausible availability concern. | app.py:L195-L199; app.py:L200-L212 |  |
| 56 | Data Flow Flag submission (challenge ID, flag, session cookie) Is Potentially Interrupted | Denial Of Service | Data flow: Flag submission (challenge ID, flag, session cookie) (3 TMT entries) | Not applicable | The POST must arrive before the handler checks the challenge and team membership. In particular, lines 198–199 reject a user with no team before any submission row is inserted; after that precondition, a completed request can write an attempt, so a lost acknowledgement is distinct from a request that never arrived. | app.py:L195-L199; app.py:L200-L212 |  |
| 57 | Submissions May be Subject to Elevation of Privilege Using Remote Code Execution | Elevation Of Privilege | Submissions (4 TMT entries) | Not applicable | The Submissions routes process identifiers, ordinary form values, database rows, or file contents; the reviewed handler does not call `eval`, `exec`, a shell, or a dynamic code loader. For this element the TMT RCE scenario is not supported by the implementation. Any separate output-injection or path-handling issue is recorded under its own threat rather than described as proven RCE. | app.py:L195-L199; app.py:L200-L212 |  |
| 58 | Elevation by Changing the Execution Flow in Submissions | Elevation Of Privilege | Submissions (4 TMT entries) | Not applicable | The route parses the challenge ID as an integer, requires a team membership before writing, and compares the submitted flag against a stored password hash. It does not interpret the flag as code or use it to choose a privileged server-side function. Missing rate limits and duplicate-solve controls are separate business-logic issues. | app.py:L195-L199; app.py:L200-L212 |  |
| 59 | Data Flow Submission result (team-required message or correct/incorrect result, points message, redirect) Is Potentially Interrupted | Denial Of Service | Data flow: Submission result (team-required message or correct/incorrect result, points message, redirect) (3 TMT entries) | Not applicable | The route commits the submission and any correct-solve row before returning the flash result and redirect. If the browser loses that reply, the user may retry without knowing the first attempt was stored; repeated correct submissions can create additional solve rows, which is documented separately as a scoring/business-logic issue. | app.py:L195-L212 |  |
| 60 | Spoofing the Teams Process | Spoofing | Teams (12 TMT entries) | Not applicable | Teams is a route group inside the same Flask application, not a separate operating-system process or network service with an independently authenticated identity. The code invokes the function through Flask routing and does not establish process-to-process trust for this element. A malicious request or unsafe input would be an input-validation/authorization issue, not spoofing the process itself. | app.py:L214-L220; app.py:L222-L228; app.py:L230-L236 |  |
| 61 | Potential Lack of Input Validation for Teams | Tampering | Teams (9 TMT entries) | Rejected | The team-detail and leaderboard identifiers use integer path converters, the join form converts `team_id` to an integer, SQL values are bound as parameters, and the supplied invite code is compared with the stored code before membership is inserted. These checks address the inputs represented by the grouped team interactions. The missing membership check on viewing another team is an authorization issue, not a failure to validate the supplied ID or invite code. | app.py:L214-L220; app.py:L222-L228; app.py:L230-L236 |  |
| 62 | Potential Data Repudiation by Teams | Repudiation | Teams (10 TMT entries) | Accepted | The join operation inserts a user/team membership row, but the members table has no join timestamp or separate audit history recording the invite-code check and request context. The current membership state shows who belongs to a team, but it does not preserve a complete history of membership changes. The operation is therefore not fully attributable over time. | app.py:L214-L220; app.py:L222-L228; app.py:L230-L236 |  |
| 63 | Potential Process Crash or Stop for Teams | Denial Of Service | Teams (10 TMT entries) | Accepted | The Teams process performs synchronous work with no route-specific recovery for the relevant failure. The team and leaderboard handlers synchronously query and render team/member/score data without pagination or local exception handling; unavailable or malformed data can fail the request. This makes request failure/process unavailability a plausible availability concern. | app.py:L214-L220; app.py:L222-L228; app.py:L230-L236 |  |
| 64 | Data Flow Leaderboard request (competition ID, session cookie) Is Potentially Interrupted | Denial Of Service | Data flow: Leaderboard request (competition ID, session cookie) (3 TMT entries) | Not applicable | A blocked leaderboard GET does not execute the score aggregation query. The current handler does not use the supplied competition ID in that query, but interruption still only prevents this read-only page request from being processed; it cannot modify awarded points. | app.py:L214-L220 |  |
| 65 | Teams May be Subject to Elevation of Privilege Using Remote Code Execution | Elevation Of Privilege | Teams (10 TMT entries) | Not applicable | The Teams routes process identifiers, ordinary form values, database rows, or file contents; the reviewed handler does not call `eval`, `exec`, a shell, or a dynamic code loader. For this element the TMT RCE scenario is not supported by the implementation. Any separate output-injection or path-handling issue is recorded under its own threat rather than described as proven RCE. | app.py:L214-L220; app.py:L222-L228; app.py:L230-L236 |  |
| 66 | Elevation by Changing the Execution Flow in Teams | Elevation Of Privilege | Teams (10 TMT entries) | Not applicable | Team and competition IDs are integer-constrained or converted to integers; SQL values are bound, and joining requires an exact invite-code match. The handlers do not evaluate user-supplied code or use inputs to select privileged execution. Missing team-membership authorization on viewing data is a separate access-control issue. | app.py:L214-L220; app.py:L222-L228; app.py:L230-L236 |  |
| 67 | Data Flow Leaderboard (team names and scores) Is Potentially Interrupted | Denial Of Service | Data flow: Leaderboard (team names and scores) (3 TMT entries) | Not applicable | This response displays team names and totals calculated from existing solve rows. If it is not delivered, the leaderboard is unavailable for that page load; the response itself does not insert, remove, or recalculate persistent score records. | app.py:L214-L220 |  |
| 68 | Data Flow Team details request (team ID, session cookie) Is Potentially Interrupted | Denial Of Service | Data flow: Team details request (team ID, session cookie) (3 TMT entries) | Not applicable | The team lookup and member query occur only after the requested team ID reaches `team_detail()`. A request stopped earlier causes neither SELECT to run; the lack of a membership check is a separate information-disclosure weakness when the request does arrive. | app.py:L222-L228 |  |
| 69 | Data Flow Team details (team name, members, member roles) Is Potentially Interrupted | Denial Of Service | Data flow: Team details (team name, members, member roles) (3 TMT entries) | Not applicable | This response contains the selected team's name and member list. Losing it prevents the requester from seeing those details for this attempt, but the page-rendering code does not change memberships; unauthorized visibility of another team's members is assessed separately. | app.py:L222-L228 |  |
| 70 | Data Flow Join team request (team ID, invite code, session cookie) Is Potentially Interrupted | Denial Of Service | Data flow: Join team request (team ID, invite code, session cookie) (3 TMT entries) | Not applicable | The handler needs both the team ID and invite code before it can compare the stored invite code and insert membership. If the POST never reaches the handler, no membership row is added; if a valid request is retried, `INSERT OR IGNORE` avoids a duplicate row for the same user/team pair. | app.py:L230-L236 |  |
| 71 | Data Flow Team join result (success or invalid invite, redirect) Is Potentially Interrupted | Denial Of Service | Data flow: Team join result (success or invalid invite, redirect) (3 TMT entries) | Not applicable | For a valid invite, the membership insert is committed before the redirect is returned. If the reply is lost, the user may not know they joined, but retrying the same join is handled by `INSERT OR IGNORE`; an invalid invite has no membership change to reverse. | app.py:L230-L236 |  |
| 72 | Spoofing the Profile Process | Spoofing | Profile (9 TMT entries) | Not applicable | Profile is a route group inside the same Flask application, not a separate operating-system process or network service with an independently authenticated identity. The code invokes the function through Flask routing and does not establish process-to-process trust for this element. A malicious request or unsafe input would be an input-validation/authorization issue, not spoofing the process itself. | app.py:L100-L107; app.py:L239-L247 |  |
| 73 | Potential Lack of Input Validation for Profile | Tampering | Profile (6 TMT entries) | Accepted | The profile POST accepts an email and a role value directly from the form. The email is not format-validated, and the role is not checked against an allowed list or the current user’s authority before it is written to the users table. The role field is therefore a security-sensitive untrusted input, which enables the confirmed self-promotion behavior. | app.py:L100-L107; app.py:L239-L247 |  |
| 74 | Potential Data Repudiation by Profile | Repudiation | Profile (7 TMT entries) | Accepted | A profile update overwrites the current email and, when supplied, role in the users row. There is no history table, audit log, prior-value record, or timestamp for the change. Once overwritten, the application cannot show which account requested the old-to-new change or when it happened beyond the current session. | app.py:L100-L107; app.py:L239-L247 |  |
| 75 | Potential Process Crash or Stop for Profile | Denial Of Service | Profile (7 TMT entries) | Accepted | The Profile process performs synchronous work with no route-specific recovery for the relevant failure. Profile GET/POST performs database reads and writes directly, with no route-level exception handling or rate limit; a database failure interrupts the profile request. This makes request failure/process unavailability a plausible availability concern. | app.py:L100-L107; app.py:L239-L247 |  |
| 76 | Data Flow View profile request (session cookie) Is Potentially Interrupted | Denial Of Service | Data flow: View profile request (session cookie) (3 TMT entries) | Not applicable | The profile SELECT uses the authenticated user's ID only after the GET reaches `profile()`. A dropped request therefore returns no profile page and causes no database update; the role-changing issue occurs on the separate POST flow. | app.py:L239-L247 |  |
| 77 | Profile May be Subject to Elevation of Privilege Using Remote Code Execution | Elevation Of Privilege | Profile (7 TMT entries) | Not applicable | The Profile routes process identifiers, ordinary form values, database rows, or file contents; the reviewed handler does not call `eval`, `exec`, a shell, or a dynamic code loader. For this element the TMT RCE scenario is not supported by the implementation. Any separate output-injection or path-handling issue is recorded under its own threat rather than described as proven RCE. | app.py:L100-L107; app.py:L239-L247 |  |
| 78 | Elevation by Changing the Execution Flow in Profile | Elevation Of Privilege | Profile (7 TMT entries) | Accepted | The Profile POST reads `role` from the client form and updates the current user’s role in SQLite when the value is present. `role_required` later reads the role from SQLite and grants Manage access to `admin` or `author`. The local test confirmed that Maya changed from player to admin and then gained Manage access. This is a real privilege-escalation path, not merely a generic execution-flow warning. | app.py:L100-L107; app.py:L239-L247 |  |
| 79 | Data Flow Profile form (email, role preference) Is Potentially Interrupted | Denial Of Service | Data flow: Profile form (email, role preference) (3 TMT entries) | Not applicable | This response displays the current email and role-preference fields. If the form response is interrupted, the user cannot edit those fields in that page load, but simply rendering the form does not update the account; the ability to submit a role value is reviewed under the POST flow. | app.py:L239-L247 |  |
| 80 | Data Flow Update profile (email, requested role, session cookie) Is Potentially Interrupted | Denial Of Service | Data flow: Update profile (email, requested role, session cookie) (3 TMT entries) | Not applicable | If the POST is stopped before Flask handles it, neither UPDATE statement executes. If Flask processes and commits it but the later response is lost, the requested email/role may already be stored; the security defect is the acceptance of a self-selected role, not the lost acknowledgement. | app.py:L241-L242; app.py:L239-L247 |  |
| 81 | Data Flow Profile update result (confirmation, redirect) Is Potentially Interrupted | Denial Of Service | Data flow: Profile update result (confirmation, redirect) (3 TMT entries) | Not applicable | The profile handler commits the account updates before issuing its confirmation redirect. A lost response can leave the user unsure whether the email or role change succeeded, but it does not roll back the committed change or create a second write by itself. | app.py:L239-L247 |  |
| 82 | Spoofing the Files Process | Spoofing | Files (5 TMT entries) | Not applicable | Files is a route group inside the same Flask application, not a separate operating-system process or network service with an independently authenticated identity. The code invokes the function through Flask routing and does not establish process-to-process trust for this element. A malicious request or unsafe input would be an input-validation/authorization issue, not spoofing the process itself. | app.py:L7-L10; app.py:L251-L256; app.py:L274-L292 |  |
| 83 | Potential Lack of Input Validation for Files | Tampering | Files (3 TMT entries) | Accepted | This TMT group is attached to the Files download request. The handler accepts the filename/path component and joins it to the uploads directory, but it checks only whether the resulting path exists; it does not resolve the path and confirm that it remains inside the uploads directory. That is the input-validation issue for this Files flow. The unsanitized client filename on upload belongs to the separate Manage upload flow, not this group. | app.py:L7-L10; app.py:L251-L256; app.py:L274-L292 |  |
| 84 | Potential Data Repudiation by Files | Repudiation | Files (4 TMT entries) | Accepted | The interactions grouped under Files are a download request and the returned file contents/metadata. The handler does not create an access-log or audit record containing the requesting user, requested path, time, and download result. If a user disputes having downloaded a file, the application has no corresponding record to confirm or refute that request. Upload provenance is assessed under Manage, because the upload handler is a different process. | app.py:L7-L10; app.py:L251-L256; app.py:L274-L292 |  |
| 85 | Potential Process Crash or Stop for Files | Denial Of Service | Files (4 TMT entries) | Accepted | The Files process performs synchronous work with no route-specific recovery for the relevant failure. The download handler resolves a user-supplied path and calls send_file without local error recovery; missing, inaccessible, or very large files can fail or strain the request. This makes request failure/process unavailability a plausible availability concern. | app.py:L7-L10; app.py:L251-L256; app.py:L274-L292 |  |
| 86 | Data Flow File download request (filename/path, session cookie) Is Potentially Interrupted | Denial Of Service | Data flow: File download request (filename/path, session cookie) (3 TMT entries) | Not applicable | The path join, existence check, and `send_file` call occur only after the authenticated download request reaches `challenge_file()`. If no request arrives, the filesystem is not accessed; path containment is the separate security concern when a filename is processed. | app.py:L251-L256 |  |
| 87 | Files May be Subject to Elevation of Privilege Using Remote Code Execution | Elevation Of Privilege | Files (4 TMT entries) | Not applicable | The Files routes process identifiers, ordinary form values, database rows, or file contents; the reviewed handler does not call `eval`, `exec`, a shell, or a dynamic code loader. For this element the TMT RCE scenario is not supported by the implementation. Any separate output-injection or path-handling issue is recorded under its own threat rather than described as proven RCE. | app.py:L7-L10; app.py:L251-L256; app.py:L274-L292 |  |
| 88 | Elevation by Changing the Execution Flow in Files | Elevation Of Privilege | Files (4 TMT entries) | Not applicable | The download route uses the supplied path to locate a file and send it as an attachment; it does not execute the file. The missing path-containment check is a traversal/file-disclosure risk, but the reviewed code does not show the file being run or loaded as server-side code. | app.py:L7-L10; app.py:L251-L256; app.py:L274-L292 |  |
| 89 | Data Flow Requested file contents or download error Is Potentially Interrupted | Denial Of Service | Data flow: Requested file contents or download error (3 TMT entries) | Not applicable | This response carries the selected file bytes or the route's not-found outcome. An interrupted transfer may leave the browser with an incomplete download, but the read-only download route does not alter the stored file; the path traversal concern is about which file can be selected. | app.py:L251-L256 |  |
| 90 | Spoofing the Search Process | Spoofing | Search (5 TMT entries) | Not applicable | Search is a route group inside the same Flask application, not a separate operating-system process or network service with an independently authenticated identity. The code invokes the function through Flask routing and does not establish process-to-process trust for this element. A malicious request or unsafe input would be an input-validation/authorization issue, not spoofing the process itself. | app.py:L23-L29; app.py:L258-L265 |  |
| 91 | Potential Lack of Input Validation for Search | Tampering | Search (3 TMT entries) | Accepted | The search term is not validated or bounded. It is interpolated directly into the SQL string, and is also concatenated into an HTML body that is then passed through `render_template_string`. The local test with `{{7*7}}` rendering as `49` confirms that the input is evaluated as a Jinja template. This is more than an output-escaping concern: it is a confirmed template-injection path as well as SQL injection. | app.py:L23-L29; app.py:L258-L265 | F-08; F-09 |
| 92 | Potential Data Repudiation by Search | Repudiation | Search (4 TMT entries) | Not applicable | The grouped Search handlers are read-only queries and return results; they do not perform a persistent business-state change in these interactions. The generated process-repudiation threat assumes a received action that the process could later deny. There is no concrete state-changing operation in this group whose execution lacks a record. | app.py:L23-L29; app.py:L258-L265 |  |
| 93 | Potential Process Crash or Stop for Search | Denial Of Service | Search (4 TMT entries) | Accepted | The Search process performs synchronous work with no route-specific recovery for the relevant failure. Search executes SQL built from raw input, fetches all matches, and passes a generated body through the template renderer. Malformed SQL or template input can raise an exception and abort the request. This makes request failure/process unavailability a plausible availability concern. | app.py:L23-L29; app.py:L258-L265 |  |
| 94 | Data Flow Search request (query q, session cookie) Is Potentially Interrupted | Denial Of Service | Data flow: Search request (query q, session cookie) (3 TMT entries) | Not applicable | The search query is constructed and executed only after `/search` receives `q`. If the GET never reaches Flask, no SQL statement is run for that attempt; SQL injection and Jinja evaluation are separate weaknesses in how a received query is handled. | app.py:L258-L265 |  |
| 95 | Search May be Subject to Elevation of Privilege Using Remote Code Execution | Elevation Of Privilege | Search (4 TMT entries) | Accepted | The search query is concatenated into a body that `page()` passes to `render_template_string`; the user’s harmless `{{7*7}}` test returned `49`, confirming server-side Jinja template evaluation. This establishes SSTI, not proof of arbitrary command execution. The RCE outcome itself remains unverified, but the generated RCE threat is retained as a potential escalation path arising from confirmed template injection. | app.py:L23-L29; app.py:L258-L265 | F-08 |
| 96 | Elevation by Changing the Execution Flow in Search | Elevation Of Privilege | Search (4 TMT entries) | Accepted | The search query is interpolated into SQL and concatenated into the HTML body that is recompiled by `render_template_string` inside `page()`. The local `{{7*7}}` test returned `49`, proving that attacker-controlled search input changes server-side template evaluation. SQL injection is a separate issue in the same handler. | app.py:L23-L29; app.py:L258-L265 | F-08 |
| 97 | Data Flow Search results (challenge titles, categories, points) Is Potentially Interrupted | Denial Of Service | Data flow: Search results (challenge titles, categories, points) (3 TMT entries) | Not applicable | This response contains the matching challenge summaries. If delivery fails, the user cannot view the results from that request, but the search handler does not update challenges or scores; the SQL and template injection risks arise before the response is built. | app.py:L258-L265 |  |
| 98 | Spoofing the Manage Process | Spoofing | Manage (14 TMT entries) | Not applicable | Manage is a route group inside the same Flask application, not a separate operating-system process or network service with an independently authenticated identity. The code invokes the function through Flask routing and does not establish process-to-process trust for this element. A malicious request or unsafe input would be an input-validation/authorization issue, not spoofing the process itself. | app.py:L100-L107; app.py:L267-L272; app.py:L274-L292; app.py:L294-L299 |  |
| 99 | Potential Lack of Input Validation for Manage | Tampering | Manage (7 TMT entries) | Accepted | The challenge-creation form accepts title, category, description, points, flag, hint, and an optional file without meaningful server-side validation of ranges or content. The upload filename is taken directly from the client and saved without sanitization, file-type restriction, or size limit. The announcement route also accepts title/body strings directly. These are concrete untrusted-input validation gaps. | app.py:L100-L107; app.py:L267-L272; app.py:L274-L292; app.py:L294-L299 | F-08 |
| 100 | Potential Data Repudiation by Manage | Repudiation | Manage (9 TMT entries) | Accepted | Manage creates challenge records, writes uploaded files, and creates announcements. The announcements row stores an author ID, but the challenges schema has no creator field and the upload directory stores no uploader or timestamp metadata; there is also no separate audit log for these operations. The application therefore cannot consistently attribute challenge/file changes or reconstruct their history. | app.py:L100-L107; app.py:L267-L272; app.py:L274-L292; app.py:L294-L299 |  |
| 101 | Potential Process Crash or Stop for Manage | Denial Of Service | Manage (9 TMT entries) | Accepted | The Manage process performs synchronous work with no route-specific recovery for the relevant failure. Manage lists all challenge records, creates database rows, and saves uploaded files without size limits or route-level exception handling; storage or database errors can abort the operation. This makes request failure/process unavailability a plausible availability concern. | app.py:L100-L107; app.py:L267-L272; app.py:L274-L292; app.py:L294-L299 |  |
| 102 | Data Flow Unauthorized management request (session cookie) Is Potentially Interrupted | Denial Of Service | Data flow: Unauthorized management request (session cookie) (1 TMT entry) | Not applicable | When a Player's request reaches the Manage decorator, `role_required` reads the database role and aborts with 403 before the management handler runs. If the request is interrupted earlier, no authorization decision is made and no management operation occurs; interruption does not bypass the role check. | app.py:L100-L107; app.py:L267-L272 |  |
| 103 | Manage May be Subject to Elevation of Privilege Using Remote Code Execution | Elevation Of Privilege | Manage (9 TMT entries) | Accepted | Manage stores attacker-supplied challenge/announcement content and those values are later concatenated into HTML bodies that are passed through `render_template_string` by `page()`. This creates a potential stored-template-injection path when the content is rendered. No RCE payload has been tested, so treat remote code execution as a possible consequence, not a demonstrated result. | app.py:L100-L107; app.py:L267-L272; app.py:L274-L292; app.py:L294-L299 | F-08 |
| 104 | Elevation by Changing the Execution Flow in Manage | Elevation Of Privilege | Manage (9 TMT entries) | Accepted | Manage accepts challenge and announcement content from authorized users, stores it, and later places stored values into strings that are rendered again by `page()`/`render_template_string`. This is a potential stored template-injection path in addition to the unsafe upload filename. It has not been reproduced locally, so describe it as a code-derived potential, not a confirmed exploit. | app.py:L100-L107; app.py:L267-L272; app.py:L274-L292; app.py:L294-L299 | F-08 |
| 105 | Data Flow Access denied (HTTP 403) Is Potentially Interrupted | Denial Of Service | Data flow: Access denied (HTTP 403) (1 TMT entry) | Not applicable | The 403 response is generated after the database role check rejects the Player. Losing the response can hide the denial from the browser, but the server has already refused the request and has not executed the protected Manage handler. | app.py:L100-L107; app.py:L267-L272 |  |
| 106 | Spoofing the API Process | Spoofing | API (15 TMT entries) | Not applicable | API is a route group inside the same Flask application, not a separate operating-system process or network service with an independently authenticated identity. The code invokes the function through Flask routing and does not establish process-to-process trust for this element. A malicious request or unsafe input would be an input-validation/authorization issue, not spoofing the process itself. | app.py:L301-L305; app.py:L307-L310; app.py:L312-L318 |  |
| 107 | Potential Lack of Input Validation for API | Tampering | API (9 TMT entries) | Rejected | The API routes accept only integer path identifiers or use the authenticated user ID from the session; their SQL queries bind these values as parameters. They do not accept arbitrary request-body data in the reviewed GET handlers. The challenge and team data returned are overexposed, but that is an authorization/data-disclosure issue rather than missing validation of the API inputs. | app.py:L301-L305; app.py:L307-L310; app.py:L312-L318 |  |
| 108 | Potential Data Repudiation by API | Repudiation | API (12 TMT entries) | Not applicable | The grouped API handlers are read-only queries and return results; they do not perform a persistent business-state change in these interactions. The generated process-repudiation threat assumes a received action that the process could later deny. There is no concrete state-changing operation in this group whose execution lacks a record. | app.py:L301-L305; app.py:L307-L310; app.py:L312-L318 |  |
| 109 | Potential Process Crash or Stop for API | Denial Of Service | API (12 TMT entries) | Accepted | The API process performs synchronous work with no route-specific recovery for the relevant failure. The API handlers directly query SQLite and serialize complete results; in particular team activity has no pagination, and query/serialization failures are not handled locally. This makes request failure/process unavailability a plausible availability concern. | app.py:L301-L305; app.py:L307-L310; app.py:L312-L318 |  |
| 110 | Data Flow Current-user API request (session cookie) Is Potentially Interrupted | Denial Of Service | Data flow: Current-user API request (session cookie) (3 TMT entries) | Not applicable | `/api/me` reads the user row only after the authenticated request reaches the API handler. If it does not arrive, no SELECT or JSON serialization occurs for that attempt and the account remains unchanged. | app.py:L301-L305 |  |
| 111 | API May be Subject to Elevation of Privilege Using Remote Code Execution | Elevation Of Privilege | API (12 TMT entries) | Not applicable | The API routes process identifiers, ordinary form values, database rows, or file contents; the reviewed handler does not call `eval`, `exec`, a shell, or a dynamic code loader. For this element the TMT RCE scenario is not supported by the implementation. Any separate output-injection or path-handling issue is recorded under its own threat rather than described as proven RCE. | app.py:L301-L305; app.py:L307-L310; app.py:L312-L318 |  |
| 112 | Elevation by Changing the Execution Flow in API | Elevation Of Privilege | API (12 TMT entries) | Not applicable | The API handlers perform parameterized SELECT queries and serialize rows to JSON. They do not evaluate user-supplied strings as code or invoke a shell. The sensitive fields and missing team-membership check are data-disclosure/authorization problems, not execution-flow manipulation. | app.py:L301-L305; app.py:L307-L310; app.py:L312-L318 |  |
| 113 | Data Flow Account JSON (ID, username, email, role) Is Potentially Interrupted | Denial Of Service | Data flow: Account JSON (ID, username, email, role) (3 TMT entries) | Not applicable | This JSON response returns the current account fields selected by `/api/me`. A lost reply prevents the client from receiving them but does not change the account; the question of whether those fields should be exposed is separate from availability of this response. | app.py:L301-L305 |  |
| 114 | Data Flow Challenge API request (challenge ID, session cookie) Is Potentially Interrupted | Denial Of Service | Data flow: Challenge API request (challenge ID, session cookie) (3 TMT entries) | Not applicable | The challenge ID lookup begins only after the API route receives the request. An interrupted GET causes no challenge query for that attempt; the sensitive fields are disclosed only when the later JSON response is actually delivered. | app.py:L307-L310 |  |
| 115 | Data Flow Complete challenge JSON (challenge fields, flag_hash, hint) Is Potentially Interrupted | Denial Of Service | Data flow: Complete challenge JSON (challenge fields, flag_hash, hint) (3 TMT entries) | Not applicable | The API serializes the challenge row after the database lookup succeeds. If the JSON response is interrupted, the requester may not receive the `flag_hash` or `hint`; the disclosure weakness exists when a response reaches an authenticated caller and is not caused by a failed transfer. | app.py:L307-L310; app.py:L41-L47 |  |
| 116 | Data Flow Team activity API request (team ID, session cookie) Is Potentially Interrupted | Denial Of Service | Data flow: Team activity API request (team ID, session cookie) (3 TMT entries) | Not applicable | The activity SELECT is issued only after `/api/team/<tid>/activity` receives the team ID and session. If the request is stopped before then, no submission rows are fetched; the missing membership check matters when the endpoint processes the request. | app.py:L312-L318 |  |
| 117 | Data Flow Team activity JSON (usernames, submitted flags, correctness, timestamps) Is Potentially Interrupted | Denial Of Service | Data flow: Team activity JSON (usernames, submitted flags, correctness, timestamps) (3 TMT entries) | Not applicable | This JSON response contains the selected team's submission history, including submitted flag values. Interruption prevents the caller from receiving that history on this attempt but does not alter the submission records; unauthorized disclosure is a separate access-control issue. | app.py:L312-L318; app.py:L48-L58 |  |
| 118 | Spoofing of the Admin External Destination Entity | Spoofing | Admin (18 TMT entries) | Not applicable | The Admin is the client that initiated the HTTP request. The route returns its response to that same request context; app.py does not accept a separate destination identity or forward this response to an attacker-selected recipient. Spoofing a distinct destination entity is therefore not represented by this flow. | app.py:L139-L155; app.py:L163-L171; app.py:L173-L182; app.py:L184-L193 |  |
| 119 | External Entity Admin Potentially Denies Receiving Data | Repudiation | Admin (18 TMT entries) | Not applicable | The Admin receives an ordinary HTTP page, JSON body, or redirect. The application does not implement a delivery receipt or acknowledgement protocol for this response, so it has no application-level evidence proving that the browser displayed or retained it. This is a generic receiver-repudiation scenario rather than a specific control failure in the endpoint. | app.py:L139-L155; app.py:L163-L171; app.py:L173-L182; app.py:L184-L193 |  |
| 120 | Data Flow Open management page/form (session cookie) Is Potentially Interrupted | Denial Of Service | Data flow: Open management page/form (session cookie) (2 TMT entries) | Not applicable | A management-page request must reach the decorator before a page is returned. The decorator checks the database role first, so a dropped request either never reaches that check or ends in the normal 403/authorized branch; it does not create a route around authorization. | app.py:L100-L107; app.py:L267-L272; app.py:L274-L292 |  |
| 121 | Data Flow Management page or new-challenge form Is Potentially Interrupted | Denial Of Service | Data flow: Management page or new-challenge form (2 TMT entries) | Not applicable | This response is either the challenge-management listing or the blank new-challenge form. A missing response prevents an Author/Admin from using that page load, but it does not create a challenge or upload a file because those operations require a later POST. | app.py:L267-L272; app.py:L274-L292 |  |
| 122 | Data Flow Create challenge (title, category, description, points, flag, hint, optional file) Is Potentially Interrupted | Denial Of Service | Data flow: Create challenge (title, category, description, points, flag, hint, optional file) (2 TMT entries) | Not applicable | The POST carries challenge metadata and may also carry a file. If it never reaches the handler, neither the file save nor challenge INSERT occurs; if processing fails after `f.save()` but before the INSERT/commit, an orphaned file can remain, which is a file/database consistency concern rather than simple transport loss. | app.py:L274-L292 |  |
| 123 | Data Flow Challenge creation result (redirect) Is Potentially Interrupted | Denial Of Service | Data flow: Challenge creation result (redirect) (2 TMT entries) | Not applicable | The upload and challenge-row insert are completed before the redirect is returned. If the redirect disappears, the Author/Admin may retry without seeing the first result and create a second challenge; the handler has no idempotency token to distinguish a retry from a new creation. | app.py:L274-L292 |  |
| 124 | Data Flow Create announcement (title, body, session cookie) Is Potentially Interrupted | Denial Of Service | Data flow: Create announcement (title, body, session cookie) (2 TMT entries) | Not applicable | The announcement POST must reach the role check and handler before the INSERT can occur. If it is lost before arrival, no announcement is stored; if the handler commits and only the redirect is lost, the announcement remains, so the client may be uncertain about the completed action. | app.py:L294-L299 |  |
| 125 | Data Flow Announcement creation result (redirect) Is Potentially Interrupted | Denial Of Service | Data flow: Announcement creation result (redirect) (2 TMT entries) | Not applicable | The announcement row is committed before the redirect to the dashboard is sent. A dropped response can make the Author/Admin think publishing failed even though the row exists; repeating the POST may create a second announcement because no idempotency key is used. | app.py:L294-L299 |  |
| 126 | The SQLite DB Data Store Could Be Corrupted | Tampering | SQLite DB (17 TMT entries) | Accepted | The application writes account, team, membership, challenge, submission, solve, profile, and announcement records to a local SQLite file. The schema has only limited constraints and app.py does not set database-file permissions, maintain an integrity check, or provide a protected backup/restore path. If an attacker obtains write access to the instance directory, stored identities, roles, scores, flags, or challenge data could be altered. This is conditional on host-level access; ordinary parameterized SQL does not protect the database file from an attacker who can modify it directly. | app.py:L31-L47; app.py:L49-L58 |  |
| 127 | Data Store Denies SQLite DB Potentially Writing Data | Repudiation | SQLite DB (17 TMT entries) | Not applicable | SQLite is a passive embedded storage engine; it does not act as a human or service principal that can intentionally deny having performed a write. A failed or missing write would be a database error/availability or integrity issue. The application commits its changes through sqlite3 and does not model the database as an independently accountable actor. | app.py:L31-L47; app.py:L49-L58 |  |
| 128 | Data Flow Account registration (username, email, password_hash, default role) Is Potentially Interrupted | Denial Of Service | Data flow: Account registration (username, email, password_hash, default role) (1 TMT entry) | Not applicable | This is the Flask process writing to its embedded SQLite file, not an HTTP exchange with a separate database service. A failed local INSERT/commit is a SQLite or host-storage availability problem; external network interruption does not independently interrupt this in-process database call. | app.py:L119-L137; app.py:L31-L47 |  |
| 129 | Data Store Inaccessible | Denial Of Service | SQLite DB; Uploads Folder (32 TMT entries) | Accepted | All listed elements depend on a single local SQLite file or the single uploads directory. app.py opens the database directly and accesses the folder directly; it does not provide a replica, fallback store, recovery service, or graceful degraded mode if the file/database becomes unavailable. The app therefore loses the affected functionality when the corresponding local store cannot be opened or read. This is a single-point-of-failure availability risk. | app.py:L49-L58; app.py:L7-L10; app.py:L251-L256; app.py:L274-L292 |  |
| 130 | Data Flow Registration result (new user ID) Is Potentially Interrupted | Denial Of Service | Data flow: Registration result (new user ID) (1 TMT entry) | Not applicable | The new ID is read from the SQLite cursor's `lastrowid` inside the registration handler. It is returned locally to Flask to populate the session, not transferred over a separate network link from a remote database; a database failure is the relevant availability condition. | app.py:L119-L137; app.py:L49-L58 |  |
| 131 | Data Flow Login lookup (identity) Is Potentially Interrupted | Denial Of Service | Data flow: Login lookup (identity) (1 TMT entry) | Not applicable | The identity lookup is a parameterized SELECT on the local SQLite connection. The query is not sent to a remote data service, so a network agent cannot interrupt a separate database hop; a locked or unavailable SQLite file is covered by the store-availability analysis. | app.py:L139-L155; app.py:L49-L58 |  |
| 132 | Data Flow User record (ID, password_hash, role) Is Potentially Interrupted | Denial Of Service | Data flow: User record (ID, password_hash, role) (1 TMT entry) | Not applicable | The login handler consumes the account row directly from its local SQLite cursor and checks the stored password hash. This is an internal process-to-store result, not a remote database response; the security questions are password verification and session handling rather than network delivery. | app.py:L139-L155; app.py:L31-L47 |  |
| 133 | Data Flow Read competition, challenge, and announcement records Is Potentially Interrupted | Denial Of Service | Data flow: Read competition, challenge, and announcement records (1 TMT entry) | Not applicable | These SELECT operations execute through Flask's local SQLite connection while building dashboard or competition pages. A lock or storage failure could stop the query, but there is no independent networked database connection for an outside agent to interrupt. | app.py:L163-L171; app.py:L173-L182; app.py:L184-L193; app.py:L294-L299; app.py:L49-L58 |  |
| 134 | Data Flow Competition, challenge, and announcement records Is Potentially Interrupted | Denial Of Service | Data flow: Competition, challenge, and announcement records (1 TMT entry) | Not applicable | The selected rows are returned from embedded SQLite to the calling Flask function in the same application process. They are not delivered over a second service boundary; access to unpublished challenge data is assessed as an authorization issue, not as interruption of this local return value. | app.py:L163-L171; app.py:L173-L182; app.py:L184-L193; app.py:L294-L299; app.py:L49-L58 |  |
| 135 | Data Flow Challenge and team-membership lookup (challenge ID, user ID) Is Potentially Interrupted | Denial Of Service | Data flow: Challenge and team-membership lookup (challenge ID, user ID) (1 TMT entry) | Not applicable | The submission handler uses local SQLite SELECTs to retrieve the challenge and the current user's team membership. These reads occur inside one request on the same host; an unavailable or locked database is a store-availability condition, while the team-membership requirement is a business precondition. | app.py:L195-L199; app.py:L200-L212; app.py:L49-L58 |  |
| 136 | Data Flow Submission record (user, team, challenge, submitted flag, correctness); solve record if correct Is Potentially Interrupted | Denial Of Service | Data flow: Submission record (user, team, challenge, submitted flag, correctness); solve record if correct (1 TMT entry) | Not applicable | This interaction is an INSERT into the local submissions table followed by the route's commit. It does not traverse a networked database service; transaction failure or duplicate attempts are database/business-logic concerns and are reviewed separately. The conditional solve INSERT is executed only after a correct flag is verified, then committed with the submission. A local database error could prevent persistence, but this is a transaction/scoring concern rather than an external network interruption; repeated correct submissions are separately identified as a duplicate-scoring risk. | app.py:L195-L212; app.py:L48-L58 |  |
| 137 | Data Flow Challenge record (flag_hash, points) and matching team membership Is Potentially Interrupted | Denial Of Service | Data flow: Challenge record (flag_hash, points) and matching team membership (1 TMT entry) | Not applicable | The challenge hash/points and matching team row are read from SQLite inside the submission handler. This is a local lookup used for flag verification and scoring, not a network response from an independent database service; incorrect exposure or score handling is assessed under other threats. | app.py:L195-L212; app.py:L41-L47; app.py:L49-L58 |  |
| 138 | Data Flow Team, member, invite-code, and solve-score lookup Is Potentially Interrupted | Denial Of Service | Data flow: Team, member, invite-code, and solve-score lookup (1 TMT entry) | Not applicable | The Teams routes retrieve these values from local SQLite tables. A database lock could interrupt the query, but there is no separate database network channel here; the meaningful security issue is whether the selected team/member data is authorized for the requester. | app.py:L214-L220; app.py:L222-L228; app.py:L230-L236; app.py:L49-L58 |  |
| 139 | Data Flow Team records, invite-code value, member details, and solve scores Is Potentially Interrupted | Denial Of Service | Data flow: Team records, invite-code value, member details, and solve scores (1 TMT entry) | Not applicable | The records are returned from the embedded database to the Teams process in the same Flask application. They do not cross an external service boundary; the missing team-membership check affects disclosure when the response is generated, not interruption of this local result. | app.py:L214-L220; app.py:L222-L228; app.py:L230-L236; app.py:L49-L58 |  |
| 140 | Data Flow New team membership (team ID, user ID) Is Potentially Interrupted | Denial Of Service | Data flow: New team membership (team ID, user ID) (1 TMT entry) | Not applicable | The join handler writes the membership directly to the local `members` table and commits it. `INSERT OR IGNORE` also makes a retry for the same user/team pair non-duplicating; a storage/transaction failure is a local database availability issue. | app.py:L230-L236; app.py:L31-L38; app.py:L49-L58 |  |
| 141 | Data Flow Current-user account record Is Potentially Interrupted | Denial Of Service | Data flow: Current-user account record (1 TMT entry) | Not applicable | The profile SELECT returns the current user's row from the local SQLite connection. The data is consumed by the Profile handler without a remote database exchange; exposure of the role field or the ability to change it is assessed separately. | app.py:L239-L247; app.py:L49-L58 |  |
| 142 | Data Flow Profile update (email and, when provided, role) Is Potentially Interrupted | Denial Of Service | Data flow: Profile update (email and, when provided, role) (1 TMT entry) | Not applicable | The Profile handler sends UPDATE statements to the local SQLite connection and commits them. A write failure is a database/storage issue; the consequential weakness is that the handler accepts the role supplied by the user, which is the F-03 authorization finding. | app.py:L241-L242; app.py:L239-L247 |  |
| 143 | Data Flow Current-user account lookup (user ID from session) Is Potentially Interrupted | Denial Of Service | Data flow: Current-user account lookup (user ID from session) (1 TMT entry) | Not applicable | This SELECT resolves the session's user ID against the local `users` table. It is an in-process lookup rather than a network identity-provider call; session validation and the authorization result are the relevant security controls. | app.py:L239-L247; app.py:L49-L58 |  |
| 144 | The Uploads Folder Data Store Could Be Corrupted | Tampering | Uploads Folder (2 TMT entries) | Accepted | The Manage upload handler takes the client-supplied filename and saves the uploaded content under the uploads directory without sanitizing the name or enforcing an allowed file type/size. A crafted or colliding filename can target an unintended path or overwrite an existing file if the resolved path is writable. The download handler also joins a supplied path to the same directory without checking containment. The risk is tied to the actual filesystem read/write operations, not merely to the presence of a folder. | app.py:L7-L10; app.py:L251-L256; app.py:L274-L292 |  |
| 145 | Data Store Denies Uploads Folder Potentially Writing Data | Repudiation | Uploads Folder (2 TMT entries) | Not applicable | The uploads directory is passive local storage and cannot intentionally deny that it wrote a file. The application does not maintain a file-write audit record, but the absence of provenance is an auditability gap, not a repudiation action by the directory itself. A failed or partial save is better treated as filesystem integrity/availability. | app.py:L7-L10; app.py:L251-L256; app.py:L274-L292 |  |
| 146 | Data Flow File path lookup and read request Is Potentially Interrupted | Denial Of Service | Data flow: File path lookup and read request (1 TMT entry) | Not applicable | The Files handler uses `os.path.join`, `os.path.exists`, and `send_file` against the local uploads directory. This is a local filesystem operation, not a network connection to a file server; the path-containment weakness is the relevant issue when the supplied filename is processed. | app.py:L7-L10; app.py:L251-L256 |  |
| 147 | Data Flow Stored file contents and file metadata Is Potentially Interrupted | Denial Of Service | Data flow: Stored file contents and file metadata (1 TMT entry) | Not applicable | The file bytes are read from `instance/uploads` into the Flask process before they are returned to the browser. An OS read error can make the download fail, but this local filesystem result is not a separate network service flow; unauthorized file selection is assessed under path validation. | app.py:L7-L10; app.py:L251-L256 |  |
| 148 | Data Flow Challenge search query (search term) Is Potentially Interrupted | Denial Of Service | Data flow: Challenge search query (search term) (1 TMT entry) | Not applicable | The search SQL is executed through the local SQLite connection after `q` has been interpolated into the statement. The input-injection flaw exists in query construction; interrupting this local SQL call is a database-availability condition, not a separate network-flow weakness. | app.py:L258-L265; app.py:L49-L58 |  |
| 149 | Data Flow Matching challenge records (ID, title, category, points) Is Potentially Interrupted | Denial Of Service | Data flow: Matching challenge records (ID, title, category, points) (1 TMT entry) | Not applicable | SQLite returns the matching rows directly to the Search handler before it builds the HTML response. This local query result is not a network transfer; SQL construction and the later Jinja rendering of the search term are the substantive input-handling issues. | app.py:L258-L265; app.py:L49-L58 |  |
| 150 | Data Flow Role verification (user ID) Is Potentially Interrupted | Denial Of Service | Data flow: Role verification (user ID) (1 TMT entry) | Not applicable | The `role_required` decorator performs this SELECT against the local users table before entering Manage. A database error could prevent the route from proceeding, but this is local authorization-data availability rather than interruption of a remote identity service. | app.py:L100-L107; app.py:L267-L272; app.py:L49-L58 |  |
| 151 | Data Flow Current account role (admin, author, or player) Is Potentially Interrupted | Denial Of Service | Data flow: Current account role (admin, author, or player) (1 TMT entry) | Not applicable | The role value is returned by the same local SQLite query and checked by the Flask decorator. If the value is wrong, the consequence is an authorization decision error; the return itself does not travel through an external network link. | app.py:L100-L107; app.py:L267-L272; app.py:L49-L58 |  |
| 152 | Data Flow Challenge listing query Is Potentially Interrupted | Denial Of Service | Data flow: Challenge listing query (1 TMT entry) | Not applicable | The management page obtains its challenge list using a local SQLite SELECT after the role check. A locked database can prevent the list from loading, but the route does not depend on a remote database service whose data flow could be interrupted by an external network actor. | app.py:L267-L272; app.py:L49-L58 |  |
| 153 | Data Flow Existing challenge records Is Potentially Interrupted | Denial Of Service | Data flow: Existing challenge records (1 TMT entry) | Not applicable | The challenge rows are read from SQLite and rendered by Manage within the same Flask process. Their delivery from the database is local; the role decorator controls who can obtain the page, while challenge-content exposure and unsafe rendering are assessed separately. | app.py:L267-L272; app.py:L49-L58 |  |
| 154 | Data Flow New challenge record (metadata, flag_hash, hint, file_name, publication status) Is Potentially Interrupted | Denial Of Service | Data flow: New challenge record (metadata, flag_hash, hint, file_name, publication status) (1 TMT entry) | Not applicable | The challenge INSERT is made to local SQLite after the optional file is saved. If the INSERT or commit fails, the previously saved upload may remain without a challenge row; this is a local consistency/cleanup issue, not a remote database-flow interruption. | app.py:L274-L292; app.py:L49-L58 |  |
| 155 | Data Flow New announcement record (author ID, title, body) Is Potentially Interrupted | Denial Of Service | Data flow: New announcement record (author ID, title, body) (1 TMT entry) | Not applicable | The announcement INSERT and commit occur against local SQLite inside the Manage handler. A database/storage failure may prevent persistence, but there is no independent networked database leg; the stored-content rendering issue is assessed separately. | app.py:L294-L299; app.py:L49-L58 |  |
| 156 | Data Flow Uploaded file (client-supplied filename and file contents) Is Potentially Interrupted | Denial Of Service | Data flow: Uploaded file (client-supplied filename and file contents) (1 TMT entry) | Not applicable | The upload is saved with `f.save()` to the local `instance/uploads` directory before the challenge row is inserted. A local write failure may leave a partial file, and a later database failure may leave an orphan; filename validation and upload limits are the substantive security concerns. | app.py:L7-L10; app.py:L274-L292 |  |
| 157 | Data Flow Current-user lookup (session user ID) Is Potentially Interrupted | Denial Of Service | Data flow: Current-user lookup (session user ID) (1 TMT entry) | Not applicable | The `/api/me` handler uses the session ID in a local SQLite SELECT. The account lookup does not call an external identity service, so network interruption is not a distinct issue for this database leg; the later JSON response is the external data flow. | app.py:L301-L305; app.py:L49-L58 |  |
| 158 | Data Flow Account fields (ID, username, email, role) Is Potentially Interrupted | Denial Of Service | Data flow: Account fields (ID, username, email, role) (1 TMT entry) | Not applicable | These fields are read from the local account row before `api_me()` serializes the JSON. The database-to-process movement is local; the information-disclosure question arises when the API returns the fields to the authenticated browser. | app.py:L301-L305; app.py:L49-L58 |  |
| 159 | Data Flow Challenge lookup (challenge ID) Is Potentially Interrupted | Denial Of Service | Data flow: Challenge lookup (challenge ID) (1 TMT entry) | Not applicable | The API challenge route queries the local challenges table using the supplied ID. If SQLite is unavailable the handler can fail, but there is no remote database service link; the full-row disclosure occurs in the subsequent JSON response. | app.py:L307-L310; app.py:L49-L58 |  |
| 160 | Data Flow Complete challenge row (including flag_hash and hint) Is Potentially Interrupted | Denial Of Service | Data flow: Complete challenge row (including flag_hash and hint) (1 TMT entry) | Not applicable | SQLite returns the challenge row to the API handler inside Flask, where it is converted to a dictionary. This local result is not a network transfer; the risk is that the later API response includes `flag_hash` and `hint` for any authenticated caller. | app.py:L307-L310; app.py:L41-L47; app.py:L49-L58 |  |
| 161 | Data Flow Team activity lookup (team ID) Is Potentially Interrupted | Denial Of Service | Data flow: Team activity lookup (team ID) (1 TMT entry) | Not applicable | The API activity endpoint executes its SELECT on the local SQLite connection using the supplied team ID. This is an internal database read, not a remote service request; the lack of a team-membership check is the relevant authorization weakness. | app.py:L312-L318; app.py:L49-L58 |  |
| 162 | Data Flow Submission activity records (username, submitted_flag, correctness, timestamp) Is Potentially Interrupted | Denial Of Service | Data flow: Submission activity records (username, submitted_flag, correctness, timestamp) (1 TMT entry) | Not applicable | The activity rows are returned from SQLite to the API function inside the Flask process. They become externally accessible only when the handler serializes them into the JSON response; the missing membership check is a disclosure issue, not interruption of this internal return value. | app.py:L312-L318; app.py:L48-L58; app.py:L49-L58 |  |
## Interaction register

The entries below preserve the exact distinct TMT interaction labels grouped under each title. The supplied export has **74 distinct Is Potentially Interrupted titles covering 140 TMT records**. Those groups contain **75 distinct interaction labels** because the submission/solve-record group contains two separate database writes. A separate, flow-specific explanation is provided for each of those 75 labels. Identical actor-specific copies are covered by the same explanation, while their individual TMT records remain included in the entry counts. Request flows, response flows, SQLite operations, and filesystem operations are therefore not assigned one generic explanation.

### 1. Spoofing the Anonymous Visitor External Entity (2 TMT entries)

- **STRIDE:** Spoofing
- **Interactions:** Register (username, email, password); Login (identity, password)

### 2. Elevation Using Impersonation (54 TMT entries)

- **STRIDE:** Elevation Of Privilege
- **Interactions:** Register (username, email, password); Logout request (session cookie); Login (identity, password); GET /dashboard (session cookie); Competition request (competition ID, session cookie); Challenge request (challenge ID, session cookie); Flag submission (challenge ID, flag, session cookie); Leaderboard request (competition ID, session cookie); Team details request (team ID, session cookie); Join team request (team ID, invite code, session cookie); View profile request (session cookie); Update profile (email, requested role, session cookie); File download request (filename/path, session cookie); Search request (query q, session cookie); Open management page/form (session cookie); Create challenge (title, category, description, points, flag, hint, optional file); Create announcement (title, body, session cookie); Unauthorized management request (session cookie); Current-user API request (session cookie); Challenge API request (challenge ID, session cookie); Team activity API request (team ID, session cookie)

### 3. Spoofing the Player External Entity (16 TMT entries)

- **STRIDE:** Spoofing
- **Interactions:** Logout request (session cookie); GET /dashboard (session cookie); Competition request (competition ID, session cookie); Challenge request (challenge ID, session cookie); Flag submission (challenge ID, flag, session cookie); Leaderboard request (competition ID, session cookie); Team details request (team ID, session cookie); Join team request (team ID, invite code, session cookie); View profile request (session cookie); Update profile (email, requested role, session cookie); File download request (filename/path, session cookie); Search request (query q, session cookie); Unauthorized management request (session cookie); Current-user API request (session cookie); Challenge API request (challenge ID, session cookie); Team activity API request (team ID, session cookie)

### 4. Spoofing the Author External Entity (18 TMT entries)

- **STRIDE:** Spoofing
- **Interactions:** Logout request (session cookie); GET /dashboard (session cookie); Competition request (competition ID, session cookie); Challenge request (challenge ID, session cookie); Flag submission (challenge ID, flag, session cookie); Leaderboard request (competition ID, session cookie); Team details request (team ID, session cookie); Join team request (team ID, invite code, session cookie); View profile request (session cookie); Update profile (email, requested role, session cookie); File download request (filename/path, session cookie); Search request (query q, session cookie); Open management page/form (session cookie); Create challenge (title, category, description, points, flag, hint, optional file); Create announcement (title, body, session cookie); Current-user API request (session cookie); Challenge API request (challenge ID, session cookie); Team activity API request (team ID, session cookie)

### 5. Spoofing the Admin External Entity (18 TMT entries)

- **STRIDE:** Spoofing
- **Interactions:** Logout request (session cookie); GET /dashboard (session cookie); Competition request (competition ID, session cookie); Challenge request (challenge ID, session cookie); Flag submission (challenge ID, flag, session cookie); Leaderboard request (competition ID, session cookie); Team details request (team ID, session cookie); Join team request (team ID, invite code, session cookie); View profile request (session cookie); Update profile (email, requested role, session cookie); File download request (filename/path, session cookie); Search request (query q, session cookie); Open management page/form (session cookie); Create challenge (title, category, description, points, flag, hint, optional file); Create announcement (title, body, session cookie); Current-user API request (session cookie); Challenge API request (challenge ID, session cookie); Team activity API request (team ID, session cookie)

### 6. Spoofing of Destination Data Store SQLite DB (17 TMT entries)

- **STRIDE:** Spoofing
- **Interactions:** Account registration (username, email, password_hash, default role); Login lookup (identity); Read competition, challenge, and announcement records; Challenge and team-membership lookup (challenge ID, user ID); Submission record (user, team, challenge, submitted flag, correctness); solve record if correct; Team, member, invite-code, and solve-score lookup; New team membership (team ID, user ID); Profile update (email and, when provided, role); Current-user account lookup (user ID from session); Challenge search query (search term); Role verification (user ID); Challenge listing query; New challenge record (metadata, flag_hash, hint, file_name, publication status); Current-user lookup (session user ID); Challenge lookup (challenge ID); Team activity lookup (team ID); New announcement record (author ID, title, body)

### 7. Potential Excessive Resource Consumption for Authentication or SQLite DB (2 TMT entries)

- **STRIDE:** Denial Of Service
- **Interactions:** Account registration (username, email, password_hash, default role); Login lookup (identity)

### 8. Spoofing of Source Data Store SQLite DB (12 TMT entries)

- **STRIDE:** Spoofing
- **Interactions:** Registration result (new user ID); User record (ID, password_hash, role); Competition, challenge, and announcement records; Challenge record (flag_hash, points) and matching team membership; Team records, invite-code value, member details, and solve scores; Current-user account record; Matching challenge records (ID, title, category, points); Current account role (admin, author, or player); Existing challenge records; Account fields (ID, username, email, role); Complete challenge row (including flag_hash and hint); Submission activity records (username, submitted_flag, correctness, timestamp)

### 9. Weak Access Control for a Resource (13 TMT entries)

- **STRIDE:** Information Disclosure
- **Interactions:** Registration result (new user ID); User record (ID, password_hash, role); Competition, challenge, and announcement records; Challenge record (flag_hash, points) and matching team membership; Team records, invite-code value, member details, and solve scores; Current-user account record; Stored file contents and file metadata; Matching challenge records (ID, title, category, points); Current account role (admin, author, or player); Existing challenge records; Account fields (ID, username, email, role); Complete challenge row (including flag_hash and hint); Submission activity records (username, submitted_flag, correctness, timestamp)

### 10. Potential Excessive Resource Consumption for Challenges or SQLite DB (1 TMT entry)

- **STRIDE:** Denial Of Service
- **Interactions:** Read competition, challenge, and announcement records

### 11. Potential Excessive Resource Consumption for Submissions or SQLite DB (2 TMT entries)

- **STRIDE:** Denial Of Service
- **Interactions:** Challenge and team-membership lookup (challenge ID, user ID); Submission record (user, team, challenge, submitted flag, correctness); solve record if correct

### 12. Potential Excessive Resource Consumption for Teams or SQLite DB (2 TMT entries)

- **STRIDE:** Denial Of Service
- **Interactions:** Team, member, invite-code, and solve-score lookup; New team membership (team ID, user ID)

### 13. Potential Excessive Resource Consumption for Profile or SQLite DB (2 TMT entries)

- **STRIDE:** Denial Of Service
- **Interactions:** Profile update (email and, when provided, role); Current-user account lookup (user ID from session)

### 14. Spoofing of Destination Data Store Uploads Folder (2 TMT entries)

- **STRIDE:** Spoofing
- **Interactions:** File path lookup and read request; Uploaded file (client-supplied filename and file contents)

### 15. Potential Excessive Resource Consumption for Files or Uploads Folder (1 TMT entry)

- **STRIDE:** Denial Of Service
- **Interactions:** File path lookup and read request

### 16. Spoofing of Source Data Store Uploads Folder (1 TMT entry)

- **STRIDE:** Spoofing
- **Interactions:** Stored file contents and file metadata

### 17. Potential Excessive Resource Consumption for Search or SQLite DB (1 TMT entry)

- **STRIDE:** Denial Of Service
- **Interactions:** Challenge search query (search term)

### 18. Potential Excessive Resource Consumption for Manage or SQLite DB (4 TMT entries)

- **STRIDE:** Denial Of Service
- **Interactions:** Role verification (user ID); Challenge listing query; New challenge record (metadata, flag_hash, hint, file_name, publication status); New announcement record (author ID, title, body)

### 19. Potential Lack of Input Validation for Authentication (5 TMT entries)

- **STRIDE:** Tampering
- **Interactions:** Register (username, email, password); Logout request (session cookie); Login (identity, password)

### 20. Spoofing the Authentication Process (9 TMT entries)

- **STRIDE:** Spoofing
- **Interactions:** Register (username, email, password); Logout request (session cookie); Login (identity, password); Account registration (username, email, password_hash, default role); Registration result (new user ID); Login lookup (identity); User record (ID, password_hash, role)

### 21. Potential Excessive Resource Consumption for Manage or Uploads Folder (1 TMT entry)

- **STRIDE:** Denial Of Service
- **Interactions:** Uploaded file (client-supplied filename and file contents)

### 22. Potential Excessive Resource Consumption for API or SQLite DB (3 TMT entries)

- **STRIDE:** Denial Of Service
- **Interactions:** Current-user lookup (session user ID); Challenge lookup (challenge ID); Team activity lookup (team ID)

### 23. Potential Data Repudiation by Authentication (7 TMT entries)

- **STRIDE:** Repudiation
- **Interactions:** Register (username, email, password); Logout request (session cookie); Login (identity, password); Registration result (new user ID); User record (ID, password_hash, role)

### 24. Data Flow Sniffing (73 TMT entries)

- **STRIDE:** Information Disclosure
- **Interactions:** Register (username, email, password); Logout request (session cookie); Login (identity, password); GET /dashboard (session cookie); Competition request (competition ID, session cookie); Challenge request (challenge ID, session cookie); Flag submission (challenge ID, flag, session cookie); Leaderboard request (competition ID, session cookie); Team details request (team ID, session cookie); Join team request (team ID, invite code, session cookie); View profile request (session cookie); Update profile (email, requested role, session cookie); File download request (filename/path, session cookie); Search request (query q, session cookie); Unauthorized management request (session cookie); Current-user API request (session cookie); Challenge API request (challenge ID, session cookie); Team activity API request (team ID, session cookie); Open management page/form (session cookie); Create challenge (title, category, description, points, flag, hint, optional file); Create announcement (title, body, session cookie); Account registration (username, email, password_hash, default role); Login lookup (identity); Read competition, challenge, and announcement records; Challenge and team-membership lookup (challenge ID, user ID); Submission record (user, team, challenge, submitted flag, correctness); solve record if correct; Team, member, invite-code, and solve-score lookup; New team membership (team ID, user ID); Profile update (email and, when provided, role); Current-user account lookup (user ID from session); File path lookup and read request; Challenge search query (search term); Role verification (user ID); Challenge listing query; New challenge record (metadata, flag_hash, hint, file_name, publication status); New announcement record (author ID, title, body); Uploaded file (client-supplied filename and file contents); Current-user lookup (session user ID); Challenge lookup (challenge ID); Team activity lookup (team ID)

### 25. Potential Process Crash or Stop for Authentication (7 TMT entries)

- **STRIDE:** Denial Of Service
- **Interactions:** Register (username, email, password); Logout request (session cookie); Login (identity, password); Registration result (new user ID); User record (ID, password_hash, role)

### 26. Data Flow Register (username, email, password) Is Potentially Interrupted (1 TMT entry)

- **STRIDE:** Denial Of Service
- **Interactions:** Register (username, email, password)
- **Interaction-specific reasoning:**
  - `Register (username, email, password)` — If this registration POST is stopped before Flask receives it, the validation and INSERT do not run, so no half-created account is left by this request. The user can submit the form again; this is a generic HTTP availability event rather than a registration-specific data-integrity defect.
- **Evidence:** app.py:L119-L137

### 27. Authentication May be Subject to Elevation of Privilege Using Remote Code Execution (7 TMT entries)

- **STRIDE:** Elevation Of Privilege
- **Interactions:** Register (username, email, password); Logout request (session cookie); Login (identity, password); Registration result (new user ID); User record (ID, password_hash, role)

### 28. Elevation by Changing the Execution Flow in Authentication (7 TMT entries)

- **STRIDE:** Elevation Of Privilege
- **Interactions:** Register (username, email, password); Logout request (session cookie); Login (identity, password); Registration result (new user ID); User record (ID, password_hash, role)

### 29. Spoofing of the Anonymous Visitor External Destination Entity (2 TMT entries)

- **STRIDE:** Spoofing
- **Interactions:** Registration form/result (success, error, redirect, session); Login form/result (success, failure, redirect, session)

### 30. External Entity Anonymous Visitor Potentially Denies Receiving Data (2 TMT entries)

- **STRIDE:** Repudiation
- **Interactions:** Registration form/result (success, error, redirect, session); Login form/result (success, failure, redirect, session)

### 31. Data Flow Registration form/result (success, error, redirect, session) Is Potentially Interrupted (1 TMT entry)

- **STRIDE:** Denial Of Service
- **Interactions:** Registration form/result (success, error, redirect, session)
- **Interaction-specific reasoning:**
  - `Registration form/result (success, error, redirect, session)` — The registration response carries the result and, after a successful insert, the session cookie. If the response is lost after the commit, the account can already exist while the browser has not received its authenticated cookie; a retry may then hit the username/email uniqueness constraint and show the generic registration failure.
- **Evidence:** app.py:L119-L137

### 32. Data Flow Logout request (session cookie) Is Potentially Interrupted (3 TMT entries)

- **STRIDE:** Denial Of Service
- **Interactions:** Logout request (session cookie)

- **Interaction-specific reasoning:**
  - `Logout request (session cookie)` — The logout handler only clears the session after the GET reaches Flask. If the request never arrives, `session.pop('user_id', None)` is never executed and the browser remains authenticated; the three actor-specific copies have the same effect for Player, Author, and Admin.
- **Evidence:** app.py:L157-L160

### 33. Spoofing of the Player External Destination Entity (16 TMT entries)

- **STRIDE:** Spoofing
- **Interactions:** Logout result (login redirect, updated session cookie); Dashboard (competitions, announcements); Competition details and challenge listing; Challenge page data (title, category, points, description, hint, file reference); Submission result (team-required message or correct/incorrect result, points message, redirect); Leaderboard (team names and scores); Team details (team name, members, member roles); Team join result (success or invalid invite, redirect); Profile form (email, role preference); Profile update result (confirmation, redirect); Requested file contents or download error; Search results (challenge titles, categories, points); Access denied (HTTP 403); Account JSON (ID, username, email, role); Complete challenge JSON (challenge fields, flag_hash, hint); Team activity JSON (usernames, submitted flags, correctness, timestamps)

### 34. External Entity Player Potentially Denies Receiving Data (16 TMT entries)

- **STRIDE:** Repudiation
- **Interactions:** Logout result (login redirect, updated session cookie); Dashboard (competitions, announcements); Competition details and challenge listing; Challenge page data (title, category, points, description, hint, file reference); Submission result (team-required message or correct/incorrect result, points message, redirect); Leaderboard (team names and scores); Team details (team name, members, member roles); Team join result (success or invalid invite, redirect); Profile form (email, role preference); Profile update result (confirmation, redirect); Requested file contents or download error; Search results (challenge titles, categories, points); Access denied (HTTP 403); Account JSON (ID, username, email, role); Complete challenge JSON (challenge fields, flag_hash, hint); Team activity JSON (usernames, submitted flags, correctness, timestamps)

### 35. Data Flow Logout result (login redirect, updated session cookie) Is Potentially Interrupted (3 TMT entries)

- **STRIDE:** Denial Of Service
- **Interactions:** Logout result (login redirect, updated session cookie)

- **Interaction-specific reasoning:**
  - `Logout result (login redirect, updated session cookie)` — The logout handler clears `user_id` and Flask returns a redirect with the updated signed session cookie. If that response is lost, the browser may retain its old cookie; because the app has no server-side session revocation list, this response-loss case matters more than a simple missing redirect.
- **Evidence:** app.py:L157-L160

### 36. Spoofing of the Author External Destination Entity (18 TMT entries)

- **STRIDE:** Spoofing
- **Interactions:** Logout result (login redirect, updated session cookie); Dashboard (competitions, announcements); Team details (team name, members, member roles); Search results (challenge titles, categories, points); Account JSON (ID, username, email, role); Competition details and challenge listing; Challenge page data (title, category, points, description, hint, file reference); Submission result (team-required message or correct/incorrect result, points message, redirect); Leaderboard (team names and scores); Team join result (success or invalid invite, redirect); Profile form (email, role preference); Profile update result (confirmation, redirect); Requested file contents or download error; Management page or new-challenge form; Challenge creation result (redirect); Announcement creation result (redirect); Complete challenge JSON (challenge fields, flag_hash, hint); Team activity JSON (usernames, submitted flags, correctness, timestamps)

### 37. External Entity Author Potentially Denies Receiving Data (18 TMT entries)

- **STRIDE:** Repudiation
- **Interactions:** Logout result (login redirect, updated session cookie); Dashboard (competitions, announcements); Team details (team name, members, member roles); Search results (challenge titles, categories, points); Account JSON (ID, username, email, role); Competition details and challenge listing; Challenge page data (title, category, points, description, hint, file reference); Submission result (team-required message or correct/incorrect result, points message, redirect); Leaderboard (team names and scores); Team join result (success or invalid invite, redirect); Profile form (email, role preference); Profile update result (confirmation, redirect); Requested file contents or download error; Management page or new-challenge form; Challenge creation result (redirect); Announcement creation result (redirect); Complete challenge JSON (challenge fields, flag_hash, hint); Team activity JSON (usernames, submitted flags, correctness, timestamps)

### 38. Data Flow Login (identity, password) Is Potentially Interrupted (1 TMT entry)

- **STRIDE:** Denial Of Service
- **Interactions:** Login (identity, password)
- **Interaction-specific reasoning:**
  - `Login (identity, password)` — A login POST that does not reach `/login` never performs the parameterized user lookup or password-hash verification, and no new authenticated session is issued. Retrying starts a fresh request; the interrupted request itself does not change the account row.
- **Evidence:** app.py:L139-L155

### 39. Data Flow Login form/result (success, failure, redirect, session) Is Potentially Interrupted (1 TMT entry)

- **STRIDE:** Denial Of Service
- **Interactions:** Login form/result (success, failure, redirect, session)
- **Interaction-specific reasoning:**
  - `Login form/result (success, failure, redirect, session)` — This response tells the browser whether the credential check succeeded and carries the signed session cookie on success. Losing it can leave the user unaware of the result and without the cookie needed for subsequent authenticated requests, but it does not change the stored password hash or account role.
- **Evidence:** app.py:L139-L155

### 40. Spoofing the Challenges Process (11 TMT entries)

- **STRIDE:** Spoofing
- **Interactions:** GET /dashboard (session cookie); Competition request (competition ID, session cookie); Challenge request (challenge ID, session cookie); Read competition, challenge, and announcement records; Competition, challenge, and announcement records

### 41. Potential Lack of Input Validation for Challenges (9 TMT entries)

- **STRIDE:** Tampering
- **Interactions:** GET /dashboard (session cookie); Competition request (competition ID, session cookie); Challenge request (challenge ID, session cookie)

### 42. Potential Data Repudiation by Challenges (10 TMT entries)

- **STRIDE:** Repudiation
- **Interactions:** GET /dashboard (session cookie); Competition request (competition ID, session cookie); Challenge request (challenge ID, session cookie); Competition, challenge, and announcement records

### 43. Potential Process Crash or Stop for Challenges (10 TMT entries)

- **STRIDE:** Denial Of Service
- **Interactions:** GET /dashboard (session cookie); Competition request (competition ID, session cookie); Challenge request (challenge ID, session cookie); Competition, challenge, and announcement records

### 44. Data Flow GET /dashboard (session cookie) Is Potentially Interrupted (3 TMT entries)

- **STRIDE:** Denial Of Service
- **Interactions:** GET /dashboard (session cookie)

- **Interaction-specific reasoning:**
  - `GET /dashboard (session cookie)` — If the dashboard GET is blocked before Flask receives it, `dashboard()` does not run its competition or announcement SELECTs and the browser receives no dashboard page. The handler is read-only, so the failed page load does not alter competition, announcement, or account data.
- **Evidence:** app.py:L163-L171

### 45. Challenges May be Subject to Elevation of Privilege Using Remote Code Execution (10 TMT entries)

- **STRIDE:** Elevation Of Privilege
- **Interactions:** GET /dashboard (session cookie); Competition request (competition ID, session cookie); Challenge request (challenge ID, session cookie); Competition, challenge, and announcement records

### 46. Elevation by Changing the Execution Flow in Challenges (10 TMT entries)

- **STRIDE:** Elevation Of Privilege
- **Interactions:** GET /dashboard (session cookie); Competition request (competition ID, session cookie); Challenge request (challenge ID, session cookie); Competition, challenge, and announcement records

### 47. Data Flow Dashboard (competitions, announcements) Is Potentially Interrupted (3 TMT entries)

- **STRIDE:** Denial Of Service
- **Interactions:** Dashboard (competitions, announcements)

- **Interaction-specific reasoning:**
  - `Dashboard (competitions, announcements)` — This response is the rendered dashboard containing competition cards and announcement content. A dropped response prevents those cards and notices from appearing in that browser session, but `dashboard()` has only read the rows; the lost response cannot undo or alter them.
- **Evidence:** app.py:L163-L171

### 48. Data Flow Competition request (competition ID, session cookie) Is Potentially Interrupted (3 TMT entries)

- **STRIDE:** Denial Of Service
- **Interactions:** Competition request (competition ID, session cookie)

- **Interaction-specific reasoning:**
  - `Competition request (competition ID, session cookie)` — The competition ID is only used after the GET reaches `competition(cid)`. If the request is interrupted first, the handler does not perform the competition lookup or fetch the challenge list for that attempt; it is safe to retry the read.
- **Evidence:** app.py:L173-L182

### 49. Data Flow Competition details and challenge listing Is Potentially Interrupted (3 TMT entries)

- **STRIDE:** Denial Of Service
- **Interactions:** Competition details and challenge listing

- **Interaction-specific reasoning:**
  - `Competition details and challenge listing` — The returned page contains the competition description and its challenge list. Losing this response hides the page for that request, but the route does not update challenge publication state, challenge content, or scores while rendering it.
- **Evidence:** app.py:L173-L182

### 50. Data Flow Challenge request (challenge ID, session cookie) Is Potentially Interrupted (3 TMT entries)

- **STRIDE:** Denial Of Service
- **Interactions:** Challenge request (challenge ID, session cookie)

- **Interaction-specific reasoning:**
  - `Challenge request (challenge ID, session cookie)` — The direct challenge lookup is not made until the GET reaches `challenge(challenge_id)`. An interrupted request therefore produces no challenge-page read for that attempt; the separate issue that the route does not check `is_published` is an authorization finding, not caused by transport loss.
- **Evidence:** app.py:L184-L193

### 51. Data Flow Challenge page data (title, category, points, description, hint, file reference) Is Potentially Interrupted (3 TMT entries)

- **STRIDE:** Denial Of Service
- **Interactions:** Challenge page data (title, category, points, description, hint, file reference)

- **Interaction-specific reasoning:**
  - `Challenge page data (title, category, points, description, hint, file reference)` — This response supplies the challenge details and the file link used by the browser. If it is cut off, the user cannot read the challenge or reach its submission form from that page load; no challenge record or flag is changed by rendering the response.
- **Evidence:** app.py:L184-L193

### 52. Spoofing the Submissions Process (6 TMT entries)

- **STRIDE:** Spoofing
- **Interactions:** Flag submission (challenge ID, flag, session cookie); Challenge and team-membership lookup (challenge ID, user ID); Submission record (user, team, challenge, submitted flag, correctness); solve record if correct; Challenge record (flag_hash, points) and matching team membership

### 53. Potential Lack of Input Validation for Submissions (3 TMT entries)

- **STRIDE:** Tampering
- **Interactions:** Flag submission (challenge ID, flag, session cookie)

### 54. Potential Data Repudiation by Submissions (4 TMT entries)

- **STRIDE:** Repudiation
- **Interactions:** Flag submission (challenge ID, flag, session cookie); Challenge record (flag_hash, points) and matching team membership

### 55. Potential Process Crash or Stop for Submissions (4 TMT entries)

- **STRIDE:** Denial Of Service
- **Interactions:** Flag submission (challenge ID, flag, session cookie); Challenge record (flag_hash, points) and matching team membership

### 56. Data Flow Flag submission (challenge ID, flag, session cookie) Is Potentially Interrupted (3 TMT entries)

- **STRIDE:** Denial Of Service
- **Interactions:** Flag submission (challenge ID, flag, session cookie)

- **Interaction-specific reasoning:**
  - `Flag submission (challenge ID, flag, session cookie)` — The POST must arrive before the handler checks the challenge and team membership. In particular, lines 198–199 reject a user with no team before any submission row is inserted; after that precondition, a completed request can write an attempt, so a lost acknowledgement is distinct from a request that never arrived.
- **Evidence:** app.py:L195-L199; app.py:L200-L212

### 57. Submissions May be Subject to Elevation of Privilege Using Remote Code Execution (4 TMT entries)

- **STRIDE:** Elevation Of Privilege
- **Interactions:** Flag submission (challenge ID, flag, session cookie); Challenge record (flag_hash, points) and matching team membership

### 58. Elevation by Changing the Execution Flow in Submissions (4 TMT entries)

- **STRIDE:** Elevation Of Privilege
- **Interactions:** Flag submission (challenge ID, flag, session cookie); Challenge record (flag_hash, points) and matching team membership

### 59. Data Flow Submission result (team-required message or correct/incorrect result, points message, redirect) Is Potentially Interrupted (3 TMT entries)

- **STRIDE:** Denial Of Service
- **Interactions:** Submission result (team-required message or correct/incorrect result, points message, redirect)

- **Interaction-specific reasoning:**
  - `Submission result (team-required message or correct/incorrect result, points message, redirect)` — The route commits the submission and any correct-solve row before returning the flash result and redirect. If the browser loses that reply, the user may retry without knowing the first attempt was stored; repeated correct submissions can create additional solve rows, which is documented separately as a scoring/business-logic issue.
- **Evidence:** app.py:L195-L212

### 60. Spoofing the Teams Process (12 TMT entries)

- **STRIDE:** Spoofing
- **Interactions:** Leaderboard request (competition ID, session cookie); Team details request (team ID, session cookie); Join team request (team ID, invite code, session cookie); Team, member, invite-code, and solve-score lookup; Team records, invite-code value, member details, and solve scores; New team membership (team ID, user ID)

### 61. Potential Lack of Input Validation for Teams (9 TMT entries)

- **STRIDE:** Tampering
- **Interactions:** Leaderboard request (competition ID, session cookie); Team details request (team ID, session cookie); Join team request (team ID, invite code, session cookie)

### 62. Potential Data Repudiation by Teams (10 TMT entries)

- **STRIDE:** Repudiation
- **Interactions:** Leaderboard request (competition ID, session cookie); Team details request (team ID, session cookie); Join team request (team ID, invite code, session cookie); Team records, invite-code value, member details, and solve scores

### 63. Potential Process Crash or Stop for Teams (10 TMT entries)

- **STRIDE:** Denial Of Service
- **Interactions:** Leaderboard request (competition ID, session cookie); Team details request (team ID, session cookie); Join team request (team ID, invite code, session cookie); Team records, invite-code value, member details, and solve scores

### 64. Data Flow Leaderboard request (competition ID, session cookie) Is Potentially Interrupted (3 TMT entries)

- **STRIDE:** Denial Of Service
- **Interactions:** Leaderboard request (competition ID, session cookie)

- **Interaction-specific reasoning:**
  - `Leaderboard request (competition ID, session cookie)` — A blocked leaderboard GET does not execute the score aggregation query. The current handler does not use the supplied competition ID in that query, but interruption still only prevents this read-only page request from being processed; it cannot modify awarded points.
- **Evidence:** app.py:L214-L220

### 65. Teams May be Subject to Elevation of Privilege Using Remote Code Execution (10 TMT entries)

- **STRIDE:** Elevation Of Privilege
- **Interactions:** Leaderboard request (competition ID, session cookie); Team details request (team ID, session cookie); Join team request (team ID, invite code, session cookie); Team records, invite-code value, member details, and solve scores

### 66. Elevation by Changing the Execution Flow in Teams (10 TMT entries)

- **STRIDE:** Elevation Of Privilege
- **Interactions:** Leaderboard request (competition ID, session cookie); Team details request (team ID, session cookie); Join team request (team ID, invite code, session cookie); Team records, invite-code value, member details, and solve scores

### 67. Data Flow Leaderboard (team names and scores) Is Potentially Interrupted (3 TMT entries)

- **STRIDE:** Denial Of Service
- **Interactions:** Leaderboard (team names and scores)

- **Interaction-specific reasoning:**
  - `Leaderboard (team names and scores)` — This response displays team names and totals calculated from existing solve rows. If it is not delivered, the leaderboard is unavailable for that page load; the response itself does not insert, remove, or recalculate persistent score records.
- **Evidence:** app.py:L214-L220

### 68. Data Flow Team details request (team ID, session cookie) Is Potentially Interrupted (3 TMT entries)

- **STRIDE:** Denial Of Service
- **Interactions:** Team details request (team ID, session cookie)

- **Interaction-specific reasoning:**
  - `Team details request (team ID, session cookie)` — The team lookup and member query occur only after the requested team ID reaches `team_detail()`. A request stopped earlier causes neither SELECT to run; the lack of a membership check is a separate information-disclosure weakness when the request does arrive.
- **Evidence:** app.py:L222-L228

### 69. Data Flow Team details (team name, members, member roles) Is Potentially Interrupted (3 TMT entries)

- **STRIDE:** Denial Of Service
- **Interactions:** Team details (team name, members, member roles)

- **Interaction-specific reasoning:**
  - `Team details (team name, members, member roles)` — This response contains the selected team's name and member list. Losing it prevents the requester from seeing those details for this attempt, but the page-rendering code does not change memberships; unauthorized visibility of another team's members is assessed separately.
- **Evidence:** app.py:L222-L228

### 70. Data Flow Join team request (team ID, invite code, session cookie) Is Potentially Interrupted (3 TMT entries)

- **STRIDE:** Denial Of Service
- **Interactions:** Join team request (team ID, invite code, session cookie)

- **Interaction-specific reasoning:**
  - `Join team request (team ID, invite code, session cookie)` — The handler needs both the team ID and invite code before it can compare the stored invite code and insert membership. If the POST never reaches the handler, no membership row is added; if a valid request is retried, `INSERT OR IGNORE` avoids a duplicate row for the same user/team pair.
- **Evidence:** app.py:L230-L236

### 71. Data Flow Team join result (success or invalid invite, redirect) Is Potentially Interrupted (3 TMT entries)

- **STRIDE:** Denial Of Service
- **Interactions:** Team join result (success or invalid invite, redirect)

- **Interaction-specific reasoning:**
  - `Team join result (success or invalid invite, redirect)` — For a valid invite, the membership insert is committed before the redirect is returned. If the reply is lost, the user may not know they joined, but retrying the same join is handled by `INSERT OR IGNORE`; an invalid invite has no membership change to reverse.
- **Evidence:** app.py:L230-L236

### 72. Spoofing the Profile Process (9 TMT entries)

- **STRIDE:** Spoofing
- **Interactions:** View profile request (session cookie); Update profile (email, requested role, session cookie); Current-user account record; Profile update (email and, when provided, role); Current-user account lookup (user ID from session)

### 73. Potential Lack of Input Validation for Profile (6 TMT entries)

- **STRIDE:** Tampering
- **Interactions:** View profile request (session cookie); Update profile (email, requested role, session cookie)

### 74. Potential Data Repudiation by Profile (7 TMT entries)

- **STRIDE:** Repudiation
- **Interactions:** View profile request (session cookie); Update profile (email, requested role, session cookie); Current-user account record

### 75. Potential Process Crash or Stop for Profile (7 TMT entries)

- **STRIDE:** Denial Of Service
- **Interactions:** View profile request (session cookie); Update profile (email, requested role, session cookie); Current-user account record

### 76. Data Flow View profile request (session cookie) Is Potentially Interrupted (3 TMT entries)

- **STRIDE:** Denial Of Service
- **Interactions:** View profile request (session cookie)

- **Interaction-specific reasoning:**
  - `View profile request (session cookie)` — The profile SELECT uses the authenticated user's ID only after the GET reaches `profile()`. A dropped request therefore returns no profile page and causes no database update; the role-changing issue occurs on the separate POST flow.
- **Evidence:** app.py:L239-L247

### 77. Profile May be Subject to Elevation of Privilege Using Remote Code Execution (7 TMT entries)

- **STRIDE:** Elevation Of Privilege
- **Interactions:** View profile request (session cookie); Update profile (email, requested role, session cookie); Current-user account record

### 78. Elevation by Changing the Execution Flow in Profile (7 TMT entries)

- **STRIDE:** Elevation Of Privilege
- **Interactions:** View profile request (session cookie); Update profile (email, requested role, session cookie); Current-user account record

### 79. Data Flow Profile form (email, role preference) Is Potentially Interrupted (3 TMT entries)

- **STRIDE:** Denial Of Service
- **Interactions:** Profile form (email, role preference)

- **Interaction-specific reasoning:**
  - `Profile form (email, role preference)` — This response displays the current email and role-preference fields. If the form response is interrupted, the user cannot edit those fields in that page load, but simply rendering the form does not update the account; the ability to submit a role value is reviewed under the POST flow.
- **Evidence:** app.py:L239-L247

### 80. Data Flow Update profile (email, requested role, session cookie) Is Potentially Interrupted (3 TMT entries)

- **STRIDE:** Denial Of Service
- **Interactions:** Update profile (email, requested role, session cookie)

- **Interaction-specific reasoning:**
  - `Update profile (email, requested role, session cookie)` — If the POST is stopped before Flask handles it, neither UPDATE statement executes. If Flask processes and commits it but the later response is lost, the requested email/role may already be stored; the security defect is the acceptance of a self-selected role, not the lost acknowledgement.
- **Evidence:** app.py:L241-L242; app.py:L239-L247

### 81. Data Flow Profile update result (confirmation, redirect) Is Potentially Interrupted (3 TMT entries)

- **STRIDE:** Denial Of Service
- **Interactions:** Profile update result (confirmation, redirect)

- **Interaction-specific reasoning:**
  - `Profile update result (confirmation, redirect)` — The profile handler commits the account updates before issuing its confirmation redirect. A lost response can leave the user unsure whether the email or role change succeeded, but it does not roll back the committed change or create a second write by itself.
- **Evidence:** app.py:L239-L247

### 82. Spoofing the Files Process (5 TMT entries)

- **STRIDE:** Spoofing
- **Interactions:** File download request (filename/path, session cookie); File path lookup and read request; Stored file contents and file metadata

### 83. Potential Lack of Input Validation for Files (3 TMT entries)

- **STRIDE:** Tampering
- **Interactions:** File download request (filename/path, session cookie)

### 84. Potential Data Repudiation by Files (4 TMT entries)

- **STRIDE:** Repudiation
- **Interactions:** File download request (filename/path, session cookie); Stored file contents and file metadata

### 85. Potential Process Crash or Stop for Files (4 TMT entries)

- **STRIDE:** Denial Of Service
- **Interactions:** File download request (filename/path, session cookie); Stored file contents and file metadata

### 86. Data Flow File download request (filename/path, session cookie) Is Potentially Interrupted (3 TMT entries)

- **STRIDE:** Denial Of Service
- **Interactions:** File download request (filename/path, session cookie)

- **Interaction-specific reasoning:**
  - `File download request (filename/path, session cookie)` — The path join, existence check, and `send_file` call occur only after the authenticated download request reaches `challenge_file()`. If no request arrives, the filesystem is not accessed; path containment is the separate security concern when a filename is processed.
- **Evidence:** app.py:L251-L256

### 87. Files May be Subject to Elevation of Privilege Using Remote Code Execution (4 TMT entries)

- **STRIDE:** Elevation Of Privilege
- **Interactions:** File download request (filename/path, session cookie); Stored file contents and file metadata

### 88. Elevation by Changing the Execution Flow in Files (4 TMT entries)

- **STRIDE:** Elevation Of Privilege
- **Interactions:** File download request (filename/path, session cookie); Stored file contents and file metadata

### 89. Data Flow Requested file contents or download error Is Potentially Interrupted (3 TMT entries)

- **STRIDE:** Denial Of Service
- **Interactions:** Requested file contents or download error

- **Interaction-specific reasoning:**
  - `Requested file contents or download error` — This response carries the selected file bytes or the route's not-found outcome. An interrupted transfer may leave the browser with an incomplete download, but the read-only download route does not alter the stored file; the path traversal concern is about which file can be selected.
- **Evidence:** app.py:L251-L256

### 90. Spoofing the Search Process (5 TMT entries)

- **STRIDE:** Spoofing
- **Interactions:** Search request (query q, session cookie); Challenge search query (search term); Matching challenge records (ID, title, category, points)

### 91. Potential Lack of Input Validation for Search (3 TMT entries)

- **STRIDE:** Tampering
- **Interactions:** Search request (query q, session cookie)

### 92. Potential Data Repudiation by Search (4 TMT entries)

- **STRIDE:** Repudiation
- **Interactions:** Search request (query q, session cookie); Matching challenge records (ID, title, category, points)

### 93. Potential Process Crash or Stop for Search (4 TMT entries)

- **STRIDE:** Denial Of Service
- **Interactions:** Search request (query q, session cookie); Matching challenge records (ID, title, category, points)

### 94. Data Flow Search request (query q, session cookie) Is Potentially Interrupted (3 TMT entries)

- **STRIDE:** Denial Of Service
- **Interactions:** Search request (query q, session cookie)

- **Interaction-specific reasoning:**
  - `Search request (query q, session cookie)` — The search query is constructed and executed only after `/search` receives `q`. If the GET never reaches Flask, no SQL statement is run for that attempt; SQL injection and Jinja evaluation are separate weaknesses in how a received query is handled.
- **Evidence:** app.py:L258-L265

### 95. Search May be Subject to Elevation of Privilege Using Remote Code Execution (4 TMT entries)

- **STRIDE:** Elevation Of Privilege
- **Interactions:** Search request (query q, session cookie); Matching challenge records (ID, title, category, points)

### 96. Elevation by Changing the Execution Flow in Search (4 TMT entries)

- **STRIDE:** Elevation Of Privilege
- **Interactions:** Search request (query q, session cookie); Matching challenge records (ID, title, category, points)

### 97. Data Flow Search results (challenge titles, categories, points) Is Potentially Interrupted (3 TMT entries)

- **STRIDE:** Denial Of Service
- **Interactions:** Search results (challenge titles, categories, points)

- **Interaction-specific reasoning:**
  - `Search results (challenge titles, categories, points)` — This response contains the matching challenge summaries. If delivery fails, the user cannot view the results from that request, but the search handler does not update challenges or scores; the SQL and template injection risks arise before the response is built.
- **Evidence:** app.py:L258-L265

### 98. Spoofing the Manage Process (14 TMT entries)

- **STRIDE:** Spoofing
- **Interactions:** Unauthorized management request (session cookie); Open management page/form (session cookie); Create challenge (title, category, description, points, flag, hint, optional file); Create announcement (title, body, session cookie); Role verification (user ID); Current account role (admin, author, or player); Challenge listing query; Existing challenge records; New challenge record (metadata, flag_hash, hint, file_name, publication status); New announcement record (author ID, title, body); Uploaded file (client-supplied filename and file contents)

### 99. Potential Lack of Input Validation for Manage (7 TMT entries)

- **STRIDE:** Tampering
- **Interactions:** Unauthorized management request (session cookie); Open management page/form (session cookie); Create challenge (title, category, description, points, flag, hint, optional file); Create announcement (title, body, session cookie)

### 100. Potential Data Repudiation by Manage (9 TMT entries)

- **STRIDE:** Repudiation
- **Interactions:** Unauthorized management request (session cookie); Open management page/form (session cookie); Create challenge (title, category, description, points, flag, hint, optional file); Create announcement (title, body, session cookie); Current account role (admin, author, or player); Existing challenge records

### 101. Potential Process Crash or Stop for Manage (9 TMT entries)

- **STRIDE:** Denial Of Service
- **Interactions:** Unauthorized management request (session cookie); Open management page/form (session cookie); Create challenge (title, category, description, points, flag, hint, optional file); Create announcement (title, body, session cookie); Current account role (admin, author, or player); Existing challenge records

### 102. Data Flow Unauthorized management request (session cookie) Is Potentially Interrupted (1 TMT entry)

- **STRIDE:** Denial Of Service
- **Interactions:** Unauthorized management request (session cookie)
- **Interaction-specific reasoning:**
  - `Unauthorized management request (session cookie)` — When a Player's request reaches the Manage decorator, `role_required` reads the database role and aborts with 403 before the management handler runs. If the request is interrupted earlier, no authorization decision is made and no management operation occurs; interruption does not bypass the role check.
- **Evidence:** app.py:L100-L107; app.py:L267-L272

### 103. Manage May be Subject to Elevation of Privilege Using Remote Code Execution (9 TMT entries)

- **STRIDE:** Elevation Of Privilege
- **Interactions:** Unauthorized management request (session cookie); Open management page/form (session cookie); Create challenge (title, category, description, points, flag, hint, optional file); Create announcement (title, body, session cookie); Current account role (admin, author, or player); Existing challenge records

### 104. Elevation by Changing the Execution Flow in Manage (9 TMT entries)

- **STRIDE:** Elevation Of Privilege
- **Interactions:** Unauthorized management request (session cookie); Open management page/form (session cookie); Create challenge (title, category, description, points, flag, hint, optional file); Create announcement (title, body, session cookie); Current account role (admin, author, or player); Existing challenge records

### 105. Data Flow Access denied (HTTP 403) Is Potentially Interrupted (1 TMT entry)

- **STRIDE:** Denial Of Service
- **Interactions:** Access denied (HTTP 403)
- **Interaction-specific reasoning:**
  - `Access denied (HTTP 403)` — The 403 response is generated after the database role check rejects the Player. Losing the response can hide the denial from the browser, but the server has already refused the request and has not executed the protected Manage handler.
- **Evidence:** app.py:L100-L107; app.py:L267-L272

### 106. Spoofing the API Process (15 TMT entries)

- **STRIDE:** Spoofing
- **Interactions:** Current-user API request (session cookie); Challenge API request (challenge ID, session cookie); Team activity API request (team ID, session cookie); Current-user lookup (session user ID); Account fields (ID, username, email, role); Challenge lookup (challenge ID); Complete challenge row (including flag_hash and hint); Team activity lookup (team ID); Submission activity records (username, submitted_flag, correctness, timestamp)

### 107. Potential Lack of Input Validation for API (9 TMT entries)

- **STRIDE:** Tampering
- **Interactions:** Current-user API request (session cookie); Challenge API request (challenge ID, session cookie); Team activity API request (team ID, session cookie)

### 108. Potential Data Repudiation by API (12 TMT entries)

- **STRIDE:** Repudiation
- **Interactions:** Current-user API request (session cookie); Challenge API request (challenge ID, session cookie); Team activity API request (team ID, session cookie); Account fields (ID, username, email, role); Complete challenge row (including flag_hash and hint); Submission activity records (username, submitted_flag, correctness, timestamp)

### 109. Potential Process Crash or Stop for API (12 TMT entries)

- **STRIDE:** Denial Of Service
- **Interactions:** Current-user API request (session cookie); Challenge API request (challenge ID, session cookie); Team activity API request (team ID, session cookie); Account fields (ID, username, email, role); Complete challenge row (including flag_hash and hint); Submission activity records (username, submitted_flag, correctness, timestamp)

### 110. Data Flow Current-user API request (session cookie) Is Potentially Interrupted (3 TMT entries)

- **STRIDE:** Denial Of Service
- **Interactions:** Current-user API request (session cookie)

- **Interaction-specific reasoning:**
  - `Current-user API request (session cookie)` — `/api/me` reads the user row only after the authenticated request reaches the API handler. If it does not arrive, no SELECT or JSON serialization occurs for that attempt and the account remains unchanged.
- **Evidence:** app.py:L301-L305

### 111. API May be Subject to Elevation of Privilege Using Remote Code Execution (12 TMT entries)

- **STRIDE:** Elevation Of Privilege
- **Interactions:** Current-user API request (session cookie); Challenge API request (challenge ID, session cookie); Team activity API request (team ID, session cookie); Account fields (ID, username, email, role); Complete challenge row (including flag_hash and hint); Submission activity records (username, submitted_flag, correctness, timestamp)

### 112. Elevation by Changing the Execution Flow in API (12 TMT entries)

- **STRIDE:** Elevation Of Privilege
- **Interactions:** Current-user API request (session cookie); Challenge API request (challenge ID, session cookie); Team activity API request (team ID, session cookie); Account fields (ID, username, email, role); Complete challenge row (including flag_hash and hint); Submission activity records (username, submitted_flag, correctness, timestamp)

### 113. Data Flow Account JSON (ID, username, email, role) Is Potentially Interrupted (3 TMT entries)

- **STRIDE:** Denial Of Service
- **Interactions:** Account JSON (ID, username, email, role)

- **Interaction-specific reasoning:**
  - `Account JSON (ID, username, email, role)` — This JSON response returns the current account fields selected by `/api/me`. A lost reply prevents the client from receiving them but does not change the account; the question of whether those fields should be exposed is separate from availability of this response.
- **Evidence:** app.py:L301-L305

### 114. Data Flow Challenge API request (challenge ID, session cookie) Is Potentially Interrupted (3 TMT entries)

- **STRIDE:** Denial Of Service
- **Interactions:** Challenge API request (challenge ID, session cookie)

- **Interaction-specific reasoning:**
  - `Challenge API request (challenge ID, session cookie)` — The challenge ID lookup begins only after the API route receives the request. An interrupted GET causes no challenge query for that attempt; the sensitive fields are disclosed only when the later JSON response is actually delivered.
- **Evidence:** app.py:L307-L310

### 115. Data Flow Complete challenge JSON (challenge fields, flag_hash, hint) Is Potentially Interrupted (3 TMT entries)

- **STRIDE:** Denial Of Service
- **Interactions:** Complete challenge JSON (challenge fields, flag_hash, hint)

- **Interaction-specific reasoning:**
  - `Complete challenge JSON (challenge fields, flag_hash, hint)` — The API serializes the challenge row after the database lookup succeeds. If the JSON response is interrupted, the requester may not receive the `flag_hash` or `hint`; the disclosure weakness exists when a response reaches an authenticated caller and is not caused by a failed transfer.
- **Evidence:** app.py:L307-L310; app.py:L41-L47

### 116. Data Flow Team activity API request (team ID, session cookie) Is Potentially Interrupted (3 TMT entries)

- **STRIDE:** Denial Of Service
- **Interactions:** Team activity API request (team ID, session cookie)

- **Interaction-specific reasoning:**
  - `Team activity API request (team ID, session cookie)` — The activity SELECT is issued only after `/api/team/<tid>/activity` receives the team ID and session. If the request is stopped before then, no submission rows are fetched; the missing membership check matters when the endpoint processes the request.
- **Evidence:** app.py:L312-L318

### 117. Data Flow Team activity JSON (usernames, submitted flags, correctness, timestamps) Is Potentially Interrupted (3 TMT entries)

- **STRIDE:** Denial Of Service
- **Interactions:** Team activity JSON (usernames, submitted flags, correctness, timestamps)

- **Interaction-specific reasoning:**
  - `Team activity JSON (usernames, submitted flags, correctness, timestamps)` — This JSON response contains the selected team's submission history, including submitted flag values. Interruption prevents the caller from receiving that history on this attempt but does not alter the submission records; unauthorized disclosure is a separate access-control issue.
- **Evidence:** app.py:L312-L318; app.py:L48-L58

### 118. Spoofing of the Admin External Destination Entity (18 TMT entries)

- **STRIDE:** Spoofing
- **Interactions:** Logout result (login redirect, updated session cookie); Dashboard (competitions, announcements); Competition details and challenge listing; Challenge page data (title, category, points, description, hint, file reference); Submission result (team-required message or correct/incorrect result, points message, redirect); Leaderboard (team names and scores); Team details (team name, members, member roles); Team join result (success or invalid invite, redirect); Profile form (email, role preference); Profile update result (confirmation, redirect); Requested file contents or download error; Search results (challenge titles, categories, points); Management page or new-challenge form; Challenge creation result (redirect); Announcement creation result (redirect); Account JSON (ID, username, email, role); Complete challenge JSON (challenge fields, flag_hash, hint); Team activity JSON (usernames, submitted flags, correctness, timestamps)

### 119. External Entity Admin Potentially Denies Receiving Data (18 TMT entries)

- **STRIDE:** Repudiation
- **Interactions:** Logout result (login redirect, updated session cookie); Dashboard (competitions, announcements); Competition details and challenge listing; Challenge page data (title, category, points, description, hint, file reference); Submission result (team-required message or correct/incorrect result, points message, redirect); Leaderboard (team names and scores); Team details (team name, members, member roles); Team join result (success or invalid invite, redirect); Profile form (email, role preference); Profile update result (confirmation, redirect); Requested file contents or download error; Search results (challenge titles, categories, points); Management page or new-challenge form; Challenge creation result (redirect); Announcement creation result (redirect); Account JSON (ID, username, email, role); Complete challenge JSON (challenge fields, flag_hash, hint); Team activity JSON (usernames, submitted flags, correctness, timestamps)

### 120. Data Flow Open management page/form (session cookie) Is Potentially Interrupted (2 TMT entries)

- **STRIDE:** Denial Of Service
- **Interactions:** Open management page/form (session cookie)

- **Interaction-specific reasoning:**
  - `Open management page/form (session cookie)` — A management-page request must reach the decorator before a page is returned. The decorator checks the database role first, so a dropped request either never reaches that check or ends in the normal 403/authorized branch; it does not create a route around authorization.
- **Evidence:** app.py:L100-L107; app.py:L267-L272; app.py:L274-L292

### 121. Data Flow Management page or new-challenge form Is Potentially Interrupted (2 TMT entries)

- **STRIDE:** Denial Of Service
- **Interactions:** Management page or new-challenge form

- **Interaction-specific reasoning:**
  - `Management page or new-challenge form` — This response is either the challenge-management listing or the blank new-challenge form. A missing response prevents an Author/Admin from using that page load, but it does not create a challenge or upload a file because those operations require a later POST.
- **Evidence:** app.py:L267-L272; app.py:L274-L292

### 122. Data Flow Create challenge (title, category, description, points, flag, hint, optional file) Is Potentially Interrupted (2 TMT entries)

- **STRIDE:** Denial Of Service
- **Interactions:** Create challenge (title, category, description, points, flag, hint, optional file)

- **Interaction-specific reasoning:**
  - `Create challenge (title, category, description, points, flag, hint, optional file)` — The POST carries challenge metadata and may also carry a file. If it never reaches the handler, neither the file save nor challenge INSERT occurs; if processing fails after `f.save()` but before the INSERT/commit, an orphaned file can remain, which is a file/database consistency concern rather than simple transport loss.
- **Evidence:** app.py:L274-L292

### 123. Data Flow Challenge creation result (redirect) Is Potentially Interrupted (2 TMT entries)

- **STRIDE:** Denial Of Service
- **Interactions:** Challenge creation result (redirect)

- **Interaction-specific reasoning:**
  - `Challenge creation result (redirect)` — The upload and challenge-row insert are completed before the redirect is returned. If the redirect disappears, the Author/Admin may retry without seeing the first result and create a second challenge; the handler has no idempotency token to distinguish a retry from a new creation.
- **Evidence:** app.py:L274-L292

### 124. Data Flow Create announcement (title, body, session cookie) Is Potentially Interrupted (2 TMT entries)

- **STRIDE:** Denial Of Service
- **Interactions:** Create announcement (title, body, session cookie)

- **Interaction-specific reasoning:**
  - `Create announcement (title, body, session cookie)` — The announcement POST must reach the role check and handler before the INSERT can occur. If it is lost before arrival, no announcement is stored; if the handler commits and only the redirect is lost, the announcement remains, so the client may be uncertain about the completed action.
- **Evidence:** app.py:L294-L299

### 125. Data Flow Announcement creation result (redirect) Is Potentially Interrupted (2 TMT entries)

- **STRIDE:** Denial Of Service
- **Interactions:** Announcement creation result (redirect)

- **Interaction-specific reasoning:**
  - `Announcement creation result (redirect)` — The announcement row is committed before the redirect to the dashboard is sent. A dropped response can make the Author/Admin think publishing failed even though the row exists; repeating the POST may create a second announcement because no idempotency key is used.
- **Evidence:** app.py:L294-L299

### 126. The SQLite DB Data Store Could Be Corrupted (17 TMT entries)

- **STRIDE:** Tampering
- **Interactions:** Account registration (username, email, password_hash, default role); Login lookup (identity); Read competition, challenge, and announcement records; Challenge and team-membership lookup (challenge ID, user ID); Submission record (user, team, challenge, submitted flag, correctness); solve record if correct; Team, member, invite-code, and solve-score lookup; New team membership (team ID, user ID); Profile update (email and, when provided, role); Current-user account lookup (user ID from session); Challenge search query (search term); Role verification (user ID); Challenge listing query; New challenge record (metadata, flag_hash, hint, file_name, publication status); New announcement record (author ID, title, body); Current-user lookup (session user ID); Challenge lookup (challenge ID); Team activity lookup (team ID)

### 127. Data Store Denies SQLite DB Potentially Writing Data (17 TMT entries)

- **STRIDE:** Repudiation
- **Interactions:** Account registration (username, email, password_hash, default role); Login lookup (identity); Read competition, challenge, and announcement records; Challenge and team-membership lookup (challenge ID, user ID); Submission record (user, team, challenge, submitted flag, correctness); solve record if correct; Team, member, invite-code, and solve-score lookup; New team membership (team ID, user ID); Profile update (email and, when provided, role); Current-user account lookup (user ID from session); Challenge search query (search term); Role verification (user ID); Challenge listing query; New challenge record (metadata, flag_hash, hint, file_name, publication status); New announcement record (author ID, title, body); Current-user lookup (session user ID); Challenge lookup (challenge ID); Team activity lookup (team ID)

### 128. Data Flow Account registration (username, email, password_hash, default role) Is Potentially Interrupted (1 TMT entry)

- **STRIDE:** Denial Of Service
- **Interactions:** Account registration (username, email, password_hash, default role)
- **Interaction-specific reasoning:**
  - `Account registration (username, email, password_hash, default role)` — This is the Flask process writing to its embedded SQLite file, not an HTTP exchange with a separate database service. A failed local INSERT/commit is a SQLite or host-storage availability problem; external network interruption does not independently interrupt this in-process database call.
- **Evidence:** app.py:L119-L137; app.py:L31-L47

### 129. Data Store Inaccessible (32 TMT entries)

- **STRIDE:** Denial Of Service
- **Interactions:** Account registration (username, email, password_hash, default role); Registration result (new user ID); Login lookup (identity); User record (ID, password_hash, role); Read competition, challenge, and announcement records; Competition, challenge, and announcement records; Challenge and team-membership lookup (challenge ID, user ID); Submission record (user, team, challenge, submitted flag, correctness); solve record if correct; Challenge record (flag_hash, points) and matching team membership; Team, member, invite-code, and solve-score lookup; Team records, invite-code value, member details, and solve scores; New team membership (team ID, user ID); Current-user account record; Profile update (email and, when provided, role); Current-user account lookup (user ID from session); File path lookup and read request; Stored file contents and file metadata; Challenge search query (search term); Matching challenge records (ID, title, category, points); Role verification (user ID); Current account role (admin, author, or player); Challenge listing query; Existing challenge records; New challenge record (metadata, flag_hash, hint, file_name, publication status); New announcement record (author ID, title, body); Uploaded file (client-supplied filename and file contents); Current-user lookup (session user ID); Account fields (ID, username, email, role); Challenge lookup (challenge ID); Complete challenge row (including flag_hash and hint); Team activity lookup (team ID); Submission activity records (username, submitted_flag, correctness, timestamp)

### 130. Data Flow Registration result (new user ID) Is Potentially Interrupted (1 TMT entry)

- **STRIDE:** Denial Of Service
- **Interactions:** Registration result (new user ID)
- **Interaction-specific reasoning:**
  - `Registration result (new user ID)` — The new ID is read from the SQLite cursor's `lastrowid` inside the registration handler. It is returned locally to Flask to populate the session, not transferred over a separate network link from a remote database; a database failure is the relevant availability condition.
- **Evidence:** app.py:L119-L137; app.py:L49-L58

### 131. Data Flow Login lookup (identity) Is Potentially Interrupted (1 TMT entry)

- **STRIDE:** Denial Of Service
- **Interactions:** Login lookup (identity)
- **Interaction-specific reasoning:**
  - `Login lookup (identity)` — The identity lookup is a parameterized SELECT on the local SQLite connection. The query is not sent to a remote data service, so a network agent cannot interrupt a separate database hop; a locked or unavailable SQLite file is covered by the store-availability analysis.
- **Evidence:** app.py:L139-L155; app.py:L49-L58

### 132. Data Flow User record (ID, password_hash, role) Is Potentially Interrupted (1 TMT entry)

- **STRIDE:** Denial Of Service
- **Interactions:** User record (ID, password_hash, role)
- **Interaction-specific reasoning:**
  - `User record (ID, password_hash, role)` — The login handler consumes the account row directly from its local SQLite cursor and checks the stored password hash. This is an internal process-to-store result, not a remote database response; the security questions are password verification and session handling rather than network delivery.
- **Evidence:** app.py:L139-L155; app.py:L31-L47

### 133. Data Flow Read competition, challenge, and announcement records Is Potentially Interrupted (1 TMT entry)

- **STRIDE:** Denial Of Service
- **Interactions:** Read competition, challenge, and announcement records
- **Interaction-specific reasoning:**
  - `Read competition, challenge, and announcement records` — These SELECT operations execute through Flask's local SQLite connection while building dashboard or competition pages. A lock or storage failure could stop the query, but there is no independent networked database connection for an outside agent to interrupt.
- **Evidence:** app.py:L163-L171; app.py:L173-L182; app.py:L184-L193; app.py:L294-L299; app.py:L49-L58

### 134. Data Flow Competition, challenge, and announcement records Is Potentially Interrupted (1 TMT entry)

- **STRIDE:** Denial Of Service
- **Interactions:** Competition, challenge, and announcement records
- **Interaction-specific reasoning:**
  - `Competition, challenge, and announcement records` — The selected rows are returned from embedded SQLite to the calling Flask function in the same application process. They are not delivered over a second service boundary; access to unpublished challenge data is assessed as an authorization issue, not as interruption of this local return value.
- **Evidence:** app.py:L163-L171; app.py:L173-L182; app.py:L184-L193; app.py:L294-L299; app.py:L49-L58

### 135. Data Flow Challenge and team-membership lookup (challenge ID, user ID) Is Potentially Interrupted (1 TMT entry)

- **STRIDE:** Denial Of Service
- **Interactions:** Challenge and team-membership lookup (challenge ID, user ID)
- **Interaction-specific reasoning:**
  - `Challenge and team-membership lookup (challenge ID, user ID)` — The submission handler uses local SQLite SELECTs to retrieve the challenge and the current user's team membership. These reads occur inside one request on the same host; an unavailable or locked database is a store-availability condition, while the team-membership requirement is a business precondition.
- **Evidence:** app.py:L195-L199; app.py:L200-L212; app.py:L49-L58

### 136. Data Flow Submission record (user, team, challenge, submitted flag, correctness); solve record if correct Is Potentially Interrupted (1 TMT entry)

- **STRIDE:** Denial Of Service
- **Interactions:** Submission record (user, team, challenge, submitted flag, correctness); solve record if correct
- **Interaction-specific reasoning:**
  - `Submission record (user, team, challenge, submitted flag, correctness)` — This interaction is an INSERT into the local submissions table followed by the route's commit. It does not traverse a networked database service; transaction failure or duplicate attempts are database/business-logic concerns and are reviewed separately.
  - `solve record if correct` — The conditional solve INSERT is executed only after a correct flag is verified, then committed with the submission. A local database error could prevent persistence, but this is a transaction/scoring concern rather than an external network interruption; repeated correct submissions are separately identified as a duplicate-scoring risk.
- **Evidence:** app.py:L195-L212; app.py:L48-L58

### 137. Data Flow Challenge record (flag_hash, points) and matching team membership Is Potentially Interrupted (1 TMT entry)

- **STRIDE:** Denial Of Service
- **Interactions:** Challenge record (flag_hash, points) and matching team membership
- **Interaction-specific reasoning:**
  - `Challenge record (flag_hash, points) and matching team membership` — The challenge hash/points and matching team row are read from SQLite inside the submission handler. This is a local lookup used for flag verification and scoring, not a network response from an independent database service; incorrect exposure or score handling is assessed under other threats.
- **Evidence:** app.py:L195-L212; app.py:L41-L47; app.py:L49-L58

### 138. Data Flow Team, member, invite-code, and solve-score lookup Is Potentially Interrupted (1 TMT entry)

- **STRIDE:** Denial Of Service
- **Interactions:** Team, member, invite-code, and solve-score lookup
- **Interaction-specific reasoning:**
  - `Team, member, invite-code, and solve-score lookup` — The Teams routes retrieve these values from local SQLite tables. A database lock could interrupt the query, but there is no separate database network channel here; the meaningful security issue is whether the selected team/member data is authorized for the requester.
- **Evidence:** app.py:L214-L220; app.py:L222-L228; app.py:L230-L236; app.py:L49-L58

### 139. Data Flow Team records, invite-code value, member details, and solve scores Is Potentially Interrupted (1 TMT entry)

- **STRIDE:** Denial Of Service
- **Interactions:** Team records, invite-code value, member details, and solve scores
- **Interaction-specific reasoning:**
  - `Team records, invite-code value, member details, and solve scores` — The records are returned from the embedded database to the Teams process in the same Flask application. They do not cross an external service boundary; the missing team-membership check affects disclosure when the response is generated, not interruption of this local result.
- **Evidence:** app.py:L214-L220; app.py:L222-L228; app.py:L230-L236; app.py:L49-L58

### 140. Data Flow New team membership (team ID, user ID) Is Potentially Interrupted (1 TMT entry)

- **STRIDE:** Denial Of Service
- **Interactions:** New team membership (team ID, user ID)
- **Interaction-specific reasoning:**
  - `New team membership (team ID, user ID)` — The join handler writes the membership directly to the local `members` table and commits it. `INSERT OR IGNORE` also makes a retry for the same user/team pair non-duplicating; a storage/transaction failure is a local database availability issue.
- **Evidence:** app.py:L230-L236; app.py:L31-L38; app.py:L49-L58

### 141. Data Flow Current-user account record Is Potentially Interrupted (1 TMT entry)

- **STRIDE:** Denial Of Service
- **Interactions:** Current-user account record
- **Interaction-specific reasoning:**
  - `Current-user account record` — The profile SELECT returns the current user's row from the local SQLite connection. The data is consumed by the Profile handler without a remote database exchange; exposure of the role field or the ability to change it is assessed separately.
- **Evidence:** app.py:L239-L247; app.py:L49-L58

### 142. Data Flow Profile update (email and, when provided, role) Is Potentially Interrupted (1 TMT entry)

- **STRIDE:** Denial Of Service
- **Interactions:** Profile update (email and, when provided, role)
- **Interaction-specific reasoning:**
  - `Profile update (email and, when provided, role)` — The Profile handler sends UPDATE statements to the local SQLite connection and commits them. A write failure is a database/storage issue; the consequential weakness is that the handler accepts the role supplied by the user, which is the F-03 authorization finding.
- **Evidence:** app.py:L241-L242; app.py:L239-L247

### 143. Data Flow Current-user account lookup (user ID from session) Is Potentially Interrupted (1 TMT entry)

- **STRIDE:** Denial Of Service
- **Interactions:** Current-user account lookup (user ID from session)
- **Interaction-specific reasoning:**
  - `Current-user account lookup (user ID from session)` — This SELECT resolves the session's user ID against the local `users` table. It is an in-process lookup rather than a network identity-provider call; session validation and the authorization result are the relevant security controls.
- **Evidence:** app.py:L239-L247; app.py:L49-L58

### 144. The Uploads Folder Data Store Could Be Corrupted (2 TMT entries)

- **STRIDE:** Tampering
- **Interactions:** File path lookup and read request; Uploaded file (client-supplied filename and file contents)

### 145. Data Store Denies Uploads Folder Potentially Writing Data (2 TMT entries)

- **STRIDE:** Repudiation
- **Interactions:** File path lookup and read request; Uploaded file (client-supplied filename and file contents)

### 146. Data Flow File path lookup and read request Is Potentially Interrupted (1 TMT entry)

- **STRIDE:** Denial Of Service
- **Interactions:** File path lookup and read request
- **Interaction-specific reasoning:**
  - `File path lookup and read request` — The Files handler uses `os.path.join`, `os.path.exists`, and `send_file` against the local uploads directory. This is a local filesystem operation, not a network connection to a file server; the path-containment weakness is the relevant issue when the supplied filename is processed.
- **Evidence:** app.py:L7-L10; app.py:L251-L256

### 147. Data Flow Stored file contents and file metadata Is Potentially Interrupted (1 TMT entry)

- **STRIDE:** Denial Of Service
- **Interactions:** Stored file contents and file metadata
- **Interaction-specific reasoning:**
  - `Stored file contents and file metadata` — The file bytes are read from `instance/uploads` into the Flask process before they are returned to the browser. An OS read error can make the download fail, but this local filesystem result is not a separate network service flow; unauthorized file selection is assessed under path validation.
- **Evidence:** app.py:L7-L10; app.py:L251-L256

### 148. Data Flow Challenge search query (search term) Is Potentially Interrupted (1 TMT entry)

- **STRIDE:** Denial Of Service
- **Interactions:** Challenge search query (search term)
- **Interaction-specific reasoning:**
  - `Challenge search query (search term)` — The search SQL is executed through the local SQLite connection after `q` has been interpolated into the statement. The input-injection flaw exists in query construction; interrupting this local SQL call is a database-availability condition, not a separate network-flow weakness.
- **Evidence:** app.py:L258-L265; app.py:L49-L58

### 149. Data Flow Matching challenge records (ID, title, category, points) Is Potentially Interrupted (1 TMT entry)

- **STRIDE:** Denial Of Service
- **Interactions:** Matching challenge records (ID, title, category, points)
- **Interaction-specific reasoning:**
  - `Matching challenge records (ID, title, category, points)` — SQLite returns the matching rows directly to the Search handler before it builds the HTML response. This local query result is not a network transfer; SQL construction and the later Jinja rendering of the search term are the substantive input-handling issues.
- **Evidence:** app.py:L258-L265; app.py:L49-L58

### 150. Data Flow Role verification (user ID) Is Potentially Interrupted (1 TMT entry)

- **STRIDE:** Denial Of Service
- **Interactions:** Role verification (user ID)
- **Interaction-specific reasoning:**
  - `Role verification (user ID)` — The `role_required` decorator performs this SELECT against the local users table before entering Manage. A database error could prevent the route from proceeding, but this is local authorization-data availability rather than interruption of a remote identity service.
- **Evidence:** app.py:L100-L107; app.py:L267-L272; app.py:L49-L58

### 151. Data Flow Current account role (admin, author, or player) Is Potentially Interrupted (1 TMT entry)

- **STRIDE:** Denial Of Service
- **Interactions:** Current account role (admin, author, or player)
- **Interaction-specific reasoning:**
  - `Current account role (admin, author, or player)` — The role value is returned by the same local SQLite query and checked by the Flask decorator. If the value is wrong, the consequence is an authorization decision error; the return itself does not travel through an external network link.
- **Evidence:** app.py:L100-L107; app.py:L267-L272; app.py:L49-L58

### 152. Data Flow Challenge listing query Is Potentially Interrupted (1 TMT entry)

- **STRIDE:** Denial Of Service
- **Interactions:** Challenge listing query
- **Interaction-specific reasoning:**
  - `Challenge listing query` — The management page obtains its challenge list using a local SQLite SELECT after the role check. A locked database can prevent the list from loading, but the route does not depend on a remote database service whose data flow could be interrupted by an external network actor.
- **Evidence:** app.py:L267-L272; app.py:L49-L58

### 153. Data Flow Existing challenge records Is Potentially Interrupted (1 TMT entry)

- **STRIDE:** Denial Of Service
- **Interactions:** Existing challenge records
- **Interaction-specific reasoning:**
  - `Existing challenge records` — The challenge rows are read from SQLite and rendered by Manage within the same Flask process. Their delivery from the database is local; the role decorator controls who can obtain the page, while challenge-content exposure and unsafe rendering are assessed separately.
- **Evidence:** app.py:L267-L272; app.py:L49-L58

### 154. Data Flow New challenge record (metadata, flag_hash, hint, file_name, publication status) Is Potentially Interrupted (1 TMT entry)

- **STRIDE:** Denial Of Service
- **Interactions:** New challenge record (metadata, flag_hash, hint, file_name, publication status)
- **Interaction-specific reasoning:**
  - `New challenge record (metadata, flag_hash, hint, file_name, publication status)` — The challenge INSERT is made to local SQLite after the optional file is saved. If the INSERT or commit fails, the previously saved upload may remain without a challenge row; this is a local consistency/cleanup issue, not a remote database-flow interruption.
- **Evidence:** app.py:L274-L292; app.py:L49-L58

### 155. Data Flow New announcement record (author ID, title, body) Is Potentially Interrupted (1 TMT entry)

- **STRIDE:** Denial Of Service
- **Interactions:** New announcement record (author ID, title, body)
- **Interaction-specific reasoning:**
  - `New announcement record (author ID, title, body)` — The announcement INSERT and commit occur against local SQLite inside the Manage handler. A database/storage failure may prevent persistence, but there is no independent networked database leg; the stored-content rendering issue is assessed separately.
- **Evidence:** app.py:L294-L299; app.py:L49-L58

### 156. Data Flow Uploaded file (client-supplied filename and file contents) Is Potentially Interrupted (1 TMT entry)

- **STRIDE:** Denial Of Service
- **Interactions:** Uploaded file (client-supplied filename and file contents)
- **Interaction-specific reasoning:**
  - `Uploaded file (client-supplied filename and file contents)` — The upload is saved with `f.save()` to the local `instance/uploads` directory before the challenge row is inserted. A local write failure may leave a partial file, and a later database failure may leave an orphan; filename validation and upload limits are the substantive security concerns.
- **Evidence:** app.py:L7-L10; app.py:L274-L292

### 157. Data Flow Current-user lookup (session user ID) Is Potentially Interrupted (1 TMT entry)

- **STRIDE:** Denial Of Service
- **Interactions:** Current-user lookup (session user ID)
- **Interaction-specific reasoning:**
  - `Current-user lookup (session user ID)` — The `/api/me` handler uses the session ID in a local SQLite SELECT. The account lookup does not call an external identity service, so network interruption is not a distinct issue for this database leg; the later JSON response is the external data flow.
- **Evidence:** app.py:L301-L305; app.py:L49-L58

### 158. Data Flow Account fields (ID, username, email, role) Is Potentially Interrupted (1 TMT entry)

- **STRIDE:** Denial Of Service
- **Interactions:** Account fields (ID, username, email, role)
- **Interaction-specific reasoning:**
  - `Account fields (ID, username, email, role)` — These fields are read from the local account row before `api_me()` serializes the JSON. The database-to-process movement is local; the information-disclosure question arises when the API returns the fields to the authenticated browser.
- **Evidence:** app.py:L301-L305; app.py:L49-L58

### 159. Data Flow Challenge lookup (challenge ID) Is Potentially Interrupted (1 TMT entry)

- **STRIDE:** Denial Of Service
- **Interactions:** Challenge lookup (challenge ID)
- **Interaction-specific reasoning:**
  - `Challenge lookup (challenge ID)` — The API challenge route queries the local challenges table using the supplied ID. If SQLite is unavailable the handler can fail, but there is no remote database service link; the full-row disclosure occurs in the subsequent JSON response.
- **Evidence:** app.py:L307-L310; app.py:L49-L58

### 160. Data Flow Complete challenge row (including flag_hash and hint) Is Potentially Interrupted (1 TMT entry)

- **STRIDE:** Denial Of Service
- **Interactions:** Complete challenge row (including flag_hash and hint)
- **Interaction-specific reasoning:**
  - `Complete challenge row (including flag_hash and hint)` — SQLite returns the challenge row to the API handler inside Flask, where it is converted to a dictionary. This local result is not a network transfer; the risk is that the later API response includes `flag_hash` and `hint` for any authenticated caller.
- **Evidence:** app.py:L307-L310; app.py:L41-L47; app.py:L49-L58

### 161. Data Flow Team activity lookup (team ID) Is Potentially Interrupted (1 TMT entry)

- **STRIDE:** Denial Of Service
- **Interactions:** Team activity lookup (team ID)
- **Interaction-specific reasoning:**
  - `Team activity lookup (team ID)` — The API activity endpoint executes its SELECT on the local SQLite connection using the supplied team ID. This is an internal database read, not a remote service request; the lack of a team-membership check is the relevant authorization weakness.
- **Evidence:** app.py:L312-L318; app.py:L49-L58

### 162. Data Flow Submission activity records (username, submitted_flag, correctness, timestamp) Is Potentially Interrupted (1 TMT entry)

- **STRIDE:** Denial Of Service
- **Interactions:** Submission activity records (username, submitted_flag, correctness, timestamp)
- **Interaction-specific reasoning:**
  - `Submission activity records (username, submitted_flag, correctness, timestamp)` — The activity rows are returned from SQLite to the API function inside the Flask process. They become externally accessible only when the handler serializes them into the JSON response; the missing membership check is a disclosure issue, not interruption of this internal return value.
- **Evidence:** app.py:L312-L318; app.py:L48-L58; app.py:L49-L58

## Missing threats

These issues were not adequately represented by the generated title groups. They are added from direct code review. A status of “confirmed locally” is used only where the user has reproduced the behavior; code-inspection items are not described as tested exploits.

1. **Self-service role escalation (F-03).** A logged-in user can submit a `role` value through `/profile`; the handler writes it to that same user’s database row. `role_required` subsequently reads the role from SQLite and permits `admin` or `author`. The user’s local Maya test confirmed that changing `player` to `admin` grants Manage access. **Confirmed locally.** Evidence: app.py:L100-L107; app.py:L241-L242.
2. **Search SQL injection.** The `q` query parameter is interpolated directly into the SQL statement before execution. Parameter binding is not used for this search query. This is confirmed by source inspection; keep it separate from the template-injection issue below. **Code-derived; local SQLi reproduction not recorded here.** Evidence: app.py:L260.
3. **Search server-side template injection (SSTI).** The search term is concatenated into the HTML body and then `page()` passes that body to `render_template_string`. The user tested `{{7*7}}` locally and the page displayed `49`, confirming that user-controlled search input is evaluated as a Jinja template. This confirms SSTI, not arbitrary command execution. **Confirmed locally.** Evidence: app.py:L23-L29; app.py:L260-L265.
4. **Unpublished challenge exposure.** The competition query retrieves challenges by competition ID without filtering `is_published`; the direct challenge route also retrieves a challenge by ID without checking its publication status. **Confirmed by code inspection; local access reproduction should be retained if available.** Evidence: app.py:L173-L182; app.py:L184-L193.
5. **Challenge API discloses sensitive fields.** The challenge API uses `SELECT *` and returns `jsonify(dict(c))`, which includes `flag_hash` and `hint` from the challenge row. **Confirmed by code inspection.** Evidence: app.py:L307-L310 (API SELECT and JSON response); app.py:L41-L47 (challenge schema fields `flag_hash` and `hint`).
6. **Team activity API lacks membership authorization.** The activity endpoint checks only that the requester is logged in. It queries submissions by the supplied team ID and returns usernames, submitted flag values, correctness, and timestamps without checking that the requester belongs to that team. **Confirmed by code inspection.** Evidence: app.py:L312-L318.
7. **Team details lack membership authorization.** The team detail route checks only login and the existence of the requested team. It returns the team name and member usernames/roles without checking membership. **Confirmed by code inspection.** Evidence: app.py:L222-L228.
8. **File download path traversal.** The download handler joins the requested path to the uploads directory and checks only whether the resulting path exists. It does not verify that the resolved path remains within the uploads directory. This is a potential traversal issue; do not call it reproduced until local evidence exists. **Code-derived; reproduction pending.** Evidence: app.py:L251-L256.
9. **Unsafe uploaded filename and unrestricted file upload.** The challenge upload uses the client-supplied `f.filename` and saves it under the uploads directory without filename sanitization, extension allowlisting, or an application-level size limit. This may permit path manipulation, overwrite, or storage exhaustion depending on the platform and runtime path handling. **Code-derived; upload abuse reproduction pending.** Evidence: app.py:L274-L280.
10. **Stored cross-site scripting (XSS) through challenge descriptions.** The challenge detail template renders `c.description` with `|safe`, so HTML or script markup stored in a challenge description is emitted without normal Jinja autoescaping. This is a browser-side stored-content injection risk and is distinct from the confirmed Search SSTI. **Code-derived; browser reproduction pending.** Evidence: app.py:L184-L193, especially app.py:L188 (`c.description|safe`).
11. **Potential stored server-side template injection through dashboard/competition content.** The dashboard and competition handlers concatenate database values such as announcement titles/bodies and challenge titles/descriptions into an HTML body, then `page()` passes that body to `render_template_string`. Jinja expressions stored in those fields may therefore be evaluated when the pages render. The harmless Search test confirms that the same `page()` rendering pattern evaluates user-controlled Jinja input, but the stored-content path has not been separately reproduced. **Code-derived; reproduction pending.** Evidence: app.py:L28-L29 (`page()` calls `render_template_string`); app.py:L163-L171 (dashboard content); app.py:L173-L182 (competition content); app.py:L274-L292 (challenge content is stored); app.py:L294-L299 (announcement content is stored).
12. **Flag guessing has no rate limit.** The submission route checks team membership and verifies each supplied flag against the stored hash, but no rate limit, lockout, or guessing cooldown is applied. The team-membership check at lines 198–199 is a precondition before a submission is written; after that, repeated guesses are accepted. **Confirmed by code inspection.** Evidence: app.py:L195-L199; app.py:L200-L212.
13. **Duplicate solve/score records may be inserted.** On every correct flag submission the code inserts a new row into `solves`; the schema does not define a uniqueness constraint on `(team_id, challenge_id)` and the handler does not check for an existing solve before insertion. Repeated correct submissions may therefore award points more than once. **Confirmed by code inspection; concurrency/duplicate scoring should be reproduced locally.** Evidence: app.py:L48-L58; app.py:L195-L199; app.py:L200-L212.

## Local evidence to retain

- **F-03 role escalation:** The user reported testing Maya changing from `player` to `admin`, then observing access to Manage; the role was subsequently restored to `player`. Keep the screenshot or a dated reproduction note from that local run in the project evidence folder. No screenshot is embedded in this Markdown file.
- **Search SSTI:** The user reported that the harmless search input `{{7*7}}` rendered as `49` at `127.0.0.1`, confirming template evaluation. Keep the screenshot or request/response capture from that local run. No screenshot is embedded in this Markdown file.

## Review limitations

- The `app.py` references identify the current `main` snapshot as of this review. If `main` changes, refresh the line references before committing.
- The code does not include deployment configuration for a production reverse proxy, HTTPS termination, operating-system file permissions, filesystem quotas, or database backups. Findings that depend on those controls are explicitly conditional.
- Search SSTI was confirmed with the harmless `{{7*7}}` expression. No remote-code-execution payload was used or claimed.
- The submission route requires team membership before inserting a submission; this precondition is included in the submission-related explanations.
