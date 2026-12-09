# 01 - Inventory

CyberRange is a single-file Flask application (`app.py`) backed by SQLite.
This document lists every route, asset, process, actor, data store and trust boundary.
Member 2 uses it to build the Level 1 DFD.

## 1. Actors

| Actor | Description |
|---|---|
| Anonymous | No session. Can only reach `/`, `/register`, `/login`, `/logout`. |
| Player | Logged in, role `player`. Default role for new registrations. |
| Author | Logged in, role `author`. Can use `/manage*` routes. |
| Admin | Logged in, role `admin`. Can use `/manage*` routes. |

## 2. Route table

| Method | Route | Login needed | Role needed | Inputs | DB tables touched | Output |
|---|---|---|---|---|---|---|
| GET | `/` | No | None | - | - | Redirect to `/dashboard` or `/login` |
| GET, POST | `/register` | No | None | username, email, password (form) | users | HTML form / redirect, sets session |
| GET, POST | `/login` | No | None | identity, password (form) | users | HTML form / redirect, sets session |
| GET | `/logout` | No check | None | - | - | Redirect to `/login` |
| GET | `/dashboard` | Yes | None | - | competitions, announcements, users | HTML |
| GET | `/competition/<cid>` | Yes | None | cid (URL) | competitions, challenges | HTML |
| GET | `/challenge/<challenge_id>` | Yes | None | challenge_id (URL) | challenges | HTML |
| POST | `/submit/<challenge_id>` | Yes | None | challenge_id (URL), flag (form) | challenges, teams, members, submissions, solves | Redirect + flash message |
| GET | `/leaderboard/<cid>` | Yes | None | cid (URL) | teams, solves | HTML |
| GET | `/team/<team_id>` | Yes | None | team_id (URL) | teams, members, users | HTML |
| POST | `/team/join` | Yes | None | team_id, invite_code (form) | teams, members | Redirect |
| GET, POST | `/profile` | Yes | None | email, role (form) | users | HTML form / redirect |
| GET | `/challenge-file/<path:filename>` | Yes | None | filename (URL) | - | File from `instance/uploads/` |
| GET | `/search` | Yes | None | q (query string) | challenges | HTML |
| GET | `/manage` | Yes | admin or author | - | challenges | HTML |
| GET, POST | `/manage/new` | Yes | admin or author | title, category, description, points, flag, hint, file (multipart form) | challenges, file system | HTML form / redirect |
| POST | `/manage/announcement` | Yes | admin or author | title, body (form) | announcements | Redirect to `/dashboard` |
| GET | `/api/me` | Yes | None | - | users | JSON |
| GET | `/api/challenge/<cid>` | Yes | None | cid (URL) | challenges | JSON |
| GET | `/api/team/<tid>/activity` | Yes | None | tid (URL) | submissions, users | JSON |

## 3. Processes

| Process | Routes | Purpose |
|---|---|---|
| Authentication | /register, /login, /logout, / | Account and session management |
| Challenges | /dashboard, /competition/<cid>, /challenge/<id> | Browse competitions and challenges |
| Submissions | /submit/<id> | Submit and validate flags |
| Teams | /leaderboard/<cid>, /team/<id>, /team/join | Team management and scoring |
| Profile | /profile | Update account information |
| Files | /challenge-file/<filename> | Download challenge files |
| Search | /search | Search challenges |
| Manage | /manage, /manage/new, /manage/announcement | Challenge and announcement management |
| API | /api/me, /api/challenge/<cid>, /api/team/<tid>/activity | Expose application data |

## 4. Assets

| Asset | Where it lives |
|---|---|
| User accounts and password hashes | `users` table |
| User roles | `users.role` (and copied to `session["role"]` at login) |
| Challenge flags (hashed) | `challenges.flag_hash` |
| Challenge content, hints, publish state | `challenges` table |
| Challenge files | `instance/uploads/` |
| Submitted flags and attempts | `submissions` table |
| Scores | `solves` table, summed by `/leaderboard/<cid>` |
| Team data and invite codes | `teams`, `members` tables |
| Announcements | `announcements` table |
| Sessions | Signed cookie, uses `SECRET_KEY` |
| SQLite database file | `instance/cyberrange.sqlite` |
| `SECRET_KEY` | `app.config["SECRET_KEY"]` in `app.py` |

## 5. Data stores

1. SQLite database: `instance/cyberrange.sqlite`. Tables: users, teams, members, competitions, challenges, submissions, solves, announcements.
2. File storage: `instance/uploads/`.
3. Session cookie (client side, signed with `SECRET_KEY`).

## 6. Trust boundaries

1. **Browser and Flask:** every form field, URL parameter, query string, uploaded file and cookie comes from the user and is untrusted input.
2. **Flask and SQLite:** all queries run from `app.py` through `db()`.
3. **Flask and the file system:** uploads are written to, and downloads read from, `instance/uploads/`.
4. **Role boundary:** anonymous, player, and author/admin. Login is checked by `login_required`; roles are checked by `role_required` (reads the role from the database).

## 7. Notes on how access control works today

- `login_required` only checks that `session["user_id"]` exists.
- `role_required` reads the user's role from the database, not from the session.
- Only `/manage`, `/manage/new` and `/manage/announcement` use `role_required`. Every other route needs login only.
- /api/challenge/<cid>, /api/team/<tid>/activity, and /team/<id> take an ID from the URL. /api/me uses the logged-in user from the session instead.
- `/profile` accepts a `role` field in the form.
- Pages are built by `page()` and the `LAYOUT` string with `render_template_string`.
- The app starts with `debug=True` in the `__main__` block.
- `/api/challenge/<cid>` returns the entire challenge row,
  including flag_hash and hint.
- `/challenge-file/<filename>` joins the supplied filename
  to the uploads directory without validating that the
  resulting path stays inside that directory.
- `/logout` removes only session["user_id"]; other session
  values, including session["role"], remain.