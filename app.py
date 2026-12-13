import hmac, os, sqlite3, uuid
from functools import wraps
from flask import Flask, g, request, session, redirect, url_for, flash, jsonify, abort, send_file, render_template_string, current_app
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename, safe_join
from markupsafe import Markup
app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY")
if not app.config["SECRET_KEY"]:
    raise RuntimeError("SECRET_KEY environment variable must be set.")
app.config["DATABASE"] = os.path.join(app.root_path, "instance", "cyberrange.sqlite")
app.config["UPLOAD_FOLDER"] = os.path.join(app.root_path, "instance", "uploads")
app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024  # F-04: 10 MB upload limit
ALLOWED_EXTENSIONS = {"txt", "zip", "png", "jpg", "jpeg", "pdf", "pcap", "bin", "7z", "gz"}
# F-05 policy: at most five incorrect guesses per team/challenge in five minutes.
app.config.setdefault("FLAG_MAX_FAILED_ATTEMPTS", 5)
app.config.setdefault("FLAG_RATE_LIMIT_WINDOW_SECONDS", 300)
# F-07 policy: at most five wrong invite codes per user in five minutes.
app.config.setdefault("JOIN_MAX_FAILED_ATTEMPTS", 5)
app.config.setdefault("JOIN_RATE_LIMIT_WINDOW_SECONDS", 300)
os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)

LAYOUT = """
<!doctype html><html><head><title>CyberRange CTF</title>
<style>
body{background:#101722;color:#e8eef7;font:16px Arial;margin:35px auto;max-width:1000px;padding:0 20px}
a{color:#65d6c5;margin-right:12px} input,textarea,select{display:block;margin:8px 0 16px;padding:10px;width:95%;background:#172333;color:white;border:1px solid #52647b}
button{padding:10px 16px;background:#55cdbb;border:0;border-radius:5px;cursor:pointer}
.card{background:#1b293a;border:1px solid #30445c;padding:18px;border-radius:10px;margin:12px 0}
small,.muted{color:#a9b7c8}.flash{background:#493c22;padding:10px;margin:10px 0}
table{width:100%;border-collapse:collapse}td,th{padding:10px;border-bottom:1px solid #34475e;text-align:left}
</style></head><body>
<nav><a href="/dashboard">CyberRange</a><a href="/profile">Profile</a><a href="/logout">Logout</a></nav>
{% for m in get_flashed_messages() %}<div class="flash">{{m}}</div>{% endfor %}
{{ body }}
</body></html>
"""

def page(template, **kwargs):
    """Render a trusted, static Jinja template with autoescaped data values.

    Callers must pass template literals, never HTML assembled from request or
    database values. The rendered result is marked safe only after Jinja has
    escaped every untrusted context value.
    """
    rendered = render_template_string(template, **kwargs)
    return render_template_string(LAYOUT, body=Markup(rendered))

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE, email TEXT UNIQUE,
 password_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'player');
CREATE TABLE IF NOT EXISTS teams(id INTEGER PRIMARY KEY, name TEXT UNIQUE, captain_id INTEGER,
 invite_code TEXT);
CREATE TABLE IF NOT EXISTS members(team_id INTEGER, user_id INTEGER, member_role TEXT DEFAULT 'member',
 PRIMARY KEY(team_id,user_id));
CREATE TABLE IF NOT EXISTS competitions(id INTEGER PRIMARY KEY, name TEXT, description TEXT, status TEXT);
CREATE TABLE IF NOT EXISTS challenges(id INTEGER PRIMARY KEY, competition_id INTEGER, title TEXT,
 category TEXT, description TEXT, points INTEGER, flag_hash TEXT, hint TEXT, file_name TEXT,
 is_published INTEGER DEFAULT 1);
CREATE TABLE IF NOT EXISTS submissions(id INTEGER PRIMARY KEY, user_id INTEGER, team_id INTEGER,
 challenge_id INTEGER, submitted_flag TEXT, is_correct INTEGER, submitted_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS solves(id INTEGER PRIMARY KEY, team_id INTEGER, challenge_id INTEGER,
 points_awarded INTEGER, solved_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS announcements(id INTEGER PRIMARY KEY, author_id INTEGER, title TEXT, body TEXT);
CREATE TABLE IF NOT EXISTS join_attempts(id INTEGER PRIMARY KEY, user_id INTEGER, team_id INTEGER,
 attempted_at TEXT DEFAULT CURRENT_TIMESTAMP);
"""

def db():
    if "db" not in g:
        g.db = sqlite3.connect(app.config["DATABASE"], timeout=10)
        g.db.row_factory = sqlite3.Row
    return g.db

@app.teardown_appcontext
def close_db(exc):
    conn = g.pop("db", None)
    if conn: conn.close()

def setup():
    conn = db()
    conn.executescript(SCHEMA)
    # F-05 migration: clean legacy duplicates once, then enforce one solve/team/challenge.
    unique_index = conn.execute("""
        SELECT 1 FROM sqlite_master
        WHERE type = 'index' AND name = 'uq_solves_team_challenge'
    """).fetchone()
    if not unique_index:
        conn.execute("""
            DELETE FROM solves
            WHERE id NOT IN (
                SELECT MIN(id) FROM solves GROUP BY team_id, challenge_id
            )
        """)
        conn.execute("""
            CREATE UNIQUE INDEX IF NOT EXISTS uq_solves_team_challenge
            ON solves(team_id, challenge_id)
        """)
    conn.execute("""
        CREATE INDEX IF NOT EXISTS ix_submissions_team_challenge_time
        ON submissions(team_id, challenge_id, submitted_at)
    """)
    conn.commit()
    if conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
        demo = [
            ("admin","admin@cyberrange.local","AdminPass!2026","admin"),
            ("maya","maya@cyberrange.local","MayaPass!2026","player"),
            ("omar","omar@cyberrange.local","OmarPass!2026","player"),
            ("sara","sara@cyberrange.local","SaraPass!2026","author")
        ]
        for u,e,p,r in demo:
            conn.execute("INSERT INTO users(username,email,password_hash,role) VALUES(?,?,?,?)",
                         (u,e,generate_password_hash(p),r))
        conn.execute("INSERT INTO teams VALUES(1,'NullPointers',2,'NULL-2026')")
        conn.execute("INSERT INTO teams VALUES(2,'PacketPirates',3,'PACKET-2026')")
        conn.execute("INSERT INTO members VALUES(1,2,'captain')")
        conn.execute("INSERT INTO members VALUES(2,3,'captain')")
        conn.execute("INSERT INTO competitions VALUES(1,'Winter CTF','Practice competition for web, crypto, forensics and reversing.','open')")
        for title,cat,desc,pts,flag,hint,pub in [
            ("Cookie Crumbs","Web","Inspect how identity and session state are handled.",100,"flag{cookie_crumbs}","What does the browser send on every request?",1),
            ("Hidden in Plain Sight","Forensics","Download the evidence bundle and inspect its metadata.",150,"flag{metadata_matters}","Look beyond the visible file contents.",1),
            ("Team Spirit","Web","A challenge about team membership and access boundaries.",200,"flag{teams_need_boundaries}","Compare the UI with what the server enforces.",0),
            ("The Scorekeeper","Business Logic","One successful solve should count once.",250,"flag{one_solve_one_score}","Think about simultaneous requests.",0)
        ]:
            conn.execute("""INSERT INTO challenges(competition_id,title,category,description,points,flag_hash,hint,is_published)
                            VALUES(1,?,?,?,?,?,?,?)""",
                         (title,cat,desc,pts,generate_password_hash(flag),hint,pub))
        conn.execute("INSERT INTO announcements VALUES(1,1,'Welcome to Winter CTF','Welcome! Read the rules before submitting flags.')")
        conn.commit()

def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("user_id"):
            return redirect("/login")
        return fn(*args, **kwargs)
    return wrapper

def role_required(*roles):
    def deco(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            if not session.get("user_id"): return redirect("/login")
            row = db().execute("SELECT role FROM users WHERE id=?", (session["user_id"],)).fetchone()
            if not row or row["role"] not in roles: abort(403)
            return fn(*args, **kwargs)
        return wrapper
    return deco

def current_role():
    row = db().execute("SELECT role FROM users WHERE id=?", (session.get("user_id"),)).fetchone()
    return row["role"] if row else None

def can_view_team(team_id):
    """F-06: only members of the team (or an admin) may see its data."""
    if current_role() == "admin":
        return True
    row = db().execute("SELECT 1 FROM members WHERE team_id=? AND user_id=?",
                       (team_id, session.get("user_id"))).fetchone()
    return row is not None

@app.before_request
def initialize():
    setup()

@app.route("/")
def index(): return redirect("/dashboard" if session.get("user_id") else "/login")

@app.route("/register", methods=["GET","POST"])
def register():
    if request.method == "POST":
        username=request.form.get("username","").strip()
        email=request.form.get("email","").strip()
        password=request.form.get("password","")
        if len(username)<3 or len(password)<8:
            flash("Username or password does not meet requirements."); return redirect("/register")
        try:
            cur=db().execute("INSERT INTO users(username,email,password_hash) VALUES(?,?,?)",
                (username,email,generate_password_hash(password)))
            db().commit()
            session["user_id"]=cur.lastrowid
            return redirect("/dashboard")
        except Exception:
            flash("Registration failed."); return redirect("/register")
    return page("""<h1>Create player account</h1><form method=post>
      Username<input name=username><Email><input name=email><label>Password</label><input name=password type=password>
      <button>Create account</button></form>""")

@app.route("/login", methods=["GET","POST"])
def login():
    if request.method=="POST":
        identity=request.form.get("identity","").strip()
        password=request.form.get("password","")
        # Search by username or email.
        user = db().execute("SELECT * FROM users WHERE username = ? OR email = ?",(identity, identity)).fetchone()
        
        if user and check_password_hash(user["password_hash"],password):
            session["user_id"]=user["id"]; session["role"]=user["role"]
            return redirect("/dashboard")
        flash("Invalid credentials.")
    return page("""<h1>Sign in to CyberRange</h1><form method=post>
      <label>Username or email</label><input name=identity>
      <label>Password</label><input name=password type=password><button>Sign in</button></form>
      <p>Demo: admin / AdminPass!2026 · maya / MayaPass!2026 · omar / OmarPass!2026 · sara / SaraPass!2026</p>
      <a href=/register>Register</a>""")

@app.route("/logout")
def logout():
    session.pop("user_id",None)
    return redirect("/login")

@app.route("/dashboard")
@login_required
def dashboard():
    comps = db().execute("SELECT * FROM competitions ORDER BY id DESC").fetchall()
    anns = db().execute("""
        SELECT announcements.*, users.username AS author
        FROM announcements
        JOIN users ON users.id = announcements.author_id
        ORDER BY announcements.id DESC
    """).fetchall()
    return page("""
        <h1>CyberRange Operations Hub</h1>
        <p>Welcome, {{ user_id }}</p>
        {% for competition in competitions %}
          <div class="card">
            <h2>{{ competition.name }}</h2>
            <p>{{ competition.description }}</p>
            <a href="/competition/{{ competition.id }}">Open competition</a>
            <a href="/leaderboard/{{ competition.id }}">Leaderboard</a>
          </div>
        {% endfor %}
        {% for announcement in announcements %}
          <div class="card">
            <h3>{{ announcement.title }}</h3>
            <div>{{ announcement.body }}</div>
            <small>By {{ announcement.author }}</small>
          </div>
        {% endfor %}
    """, user_id=session.get("user_id"), competitions=comps, announcements=anns)

@app.route("/competition/<int:cid>")
@login_required
def competition(cid):
    comp = db().execute("SELECT * FROM competitions WHERE id=?", (cid,)).fetchone()
    if not comp:
        abort(404)
    rows = db().execute(
        "SELECT * FROM challenges WHERE competition_id=?", (cid,)
    ).fetchall()
    return page("""
        <h1>{{ competition.name }}</h1>
        <p>{{ competition.description }}</p>
        {% for challenge in challenges %}
          <div class="card">
            <h3>{{ challenge.title }}</h3>
            <p>{{ challenge.category }} · {{ challenge.points }} points</p>
            <p>{{ challenge.description }}</p>
            <a href="/challenge/{{ challenge.id }}">Open challenge</a>
          </div>
        {% endfor %}
    """, competition=comp, challenges=rows)

@app.route("/challenge/<int:challenge_id>")
@login_required
def challenge(challenge_id):
    c=db().execute("SELECT * FROM challenges WHERE id=?",(challenge_id,)).fetchone()
    if not c: abort(404)
    return page("""<h1>{{c.title}}</h1><p>{{c.category}} · {{c.points}} points</p>
      <div class=card>{{c.description}}</div>
      <details><summary>Hint</summary><p>{{c.hint}}</p></details>
      {% if c.file_name %}<a href="/challenge-file/{{c.file_name}}">Download challenge file</a>{% endif %}
      <form method=post action="/submit/{{c.id}}"><label>Flag</label><input name=flag><button>Submit flag</button></form>""", c=c)

@app.route("/submit/<int:challenge_id>", methods=["POST"])
@login_required
def submit(challenge_id):
    conn = db()
    flag = request.form.get("flag", "").strip()
    if not flag:
        flash("Flag cannot be empty.")
        return redirect(f"/challenge/{challenge_id}")
    if len(flag) > 250:
        abort(400, description="Flag is too long.")

    # Serialize the check-count-insert sequence so simultaneous guesses cannot bypass limits.
    conn.execute("BEGIN IMMEDIATE")
    try:
        challenge_row = conn.execute("""
            SELECT ch.*, c.status AS competition_status
            FROM challenges ch
            JOIN competitions c ON c.id = ch.competition_id
            WHERE ch.id = ?
        """, (challenge_id,)).fetchone()
        if not challenge_row:
            abort(404)
        if not challenge_row["is_published"] or challenge_row["competition_status"] != "open":
            abort(404)

        team = conn.execute("""
            SELECT t.* FROM teams t
            JOIN members m ON m.team_id = t.id
            WHERE m.user_id = ?
            ORDER BY t.id LIMIT 1
        """, (session["user_id"],)).fetchone()
        if not team:
            conn.rollback()
            flash("Join a team first.")
            return redirect(f"/challenge/{challenge_id}")

        # A team that already solved this challenge gains nothing from more submissions, so they are
        # ignored: no new submission row, no points, and the guess limit is not consumed.
        already_solved = conn.execute(
            "SELECT 1 FROM solves WHERE team_id = ? AND challenge_id = ?", (team["id"], challenge_id)
        ).fetchone()
        if already_solved:
            conn.rollback()
            flash("This team has already solved this challenge.")
            return redirect(f"/challenge/{challenge_id}")

        max_attempts = max(1, int(current_app.config.get("FLAG_MAX_FAILED_ATTEMPTS", 5)))
        window_seconds = max(1, int(current_app.config.get("FLAG_RATE_LIMIT_WINDOW_SECONDS", 300)))
        window_modifier = f"-{window_seconds} seconds"
        recent_failures = conn.execute("""
            SELECT COUNT(*) FROM submissions
            WHERE team_id = ? AND challenge_id = ? AND is_correct = 0
              AND submitted_at >= datetime('now', ?)
        """, (team["id"], challenge_id, window_modifier)).fetchone()[0]
        if recent_failures >= max_attempts:
            conn.rollback()
            abort(429, description=(
                f"Too many incorrect flag attempts. Try again after {window_seconds} seconds."
            ))

        correct = check_password_hash(challenge_row["flag_hash"], flag)
        conn.execute("""
            INSERT INTO submissions(user_id, team_id, challenge_id, submitted_flag, is_correct)
            VALUES(?,?,?,?,?)
        """, (session["user_id"], team["id"], challenge_id, flag, int(correct)))

        if correct:
            points = max(0, int(challenge_row["points"] or 0))
            inserted = conn.execute("""
                INSERT OR IGNORE INTO solves(team_id, challenge_id, points_awarded)
                VALUES(?,?,?)
            """, (team["id"], challenge_id, points))
            if inserted.rowcount == 1:
                flash("Correct flag! Points added.")
            else:
                flash("This team has already solved this challenge.")
        else:
            flash("Incorrect flag.")
        conn.commit()
    except Exception:
        if conn.in_transaction:
            conn.rollback()
        raise
    return redirect(f"/challenge/{challenge_id}")


@app.route("/leaderboard/<int:cid>")
@login_required
def leaderboard(cid):
    competition_row = db().execute(
        "SELECT id, name FROM competitions WHERE id = ?", (cid,)
    ).fetchone()
    if not competition_row:
        abort(404)
    rows = db().execute("""
        SELECT t.name, COALESCE(SUM(s.points_awarded), 0) AS score
        FROM teams t
        LEFT JOIN solves s
          ON s.team_id = t.id
         AND s.challenge_id IN (
             SELECT id FROM challenges WHERE competition_id = ?
         )
        GROUP BY t.id, t.name
        ORDER BY score DESC, t.name ASC
    """, (cid,)).fetchall()
    return page("""
        <h1>{{ competition_name }} Leaderboard</h1>
        <table><tr><th>Team</th><th>Score</th></tr>
        {% for row in rows %}<tr><td>{{ row.name }}</td><td>{{ row.score }}</td></tr>{% endfor %}
        </table>
    """, competition_name=competition_row["name"], rows=rows)


@app.route("/team/<int:team_id>")
@login_required
def team_detail(team_id):
    team = db().execute("SELECT * FROM teams WHERE id=?", (team_id,)).fetchone()
    if not team or not can_view_team(team_id):
        abort(404)
    members = db().execute("""
        SELECT users.username, members.member_role
        FROM members
        JOIN users ON users.id = members.user_id
        WHERE members.team_id = ?
    """, (team_id,)).fetchall()
    return page("""
        <h1>Team: {{ team.name }}</h1>
        <ul>
        {% for member in members %}
          <li>{{ member.username }} — {{ member.member_role }}</li>
        {% endfor %}
        </ul>
        <a href="/api/team/{{ team_id }}/activity">Activity API</a>
    """, team=team, members=members, team_id=team_id)

@app.route("/team/join",methods=["POST"])
@login_required
def join_team():
    team_id=request.form.get("team_id",type=int); code=request.form.get("invite_code","")
    # F-07: limit invite-code guessing per user (across all teams)
    max_attempts=max(1,int(current_app.config.get("JOIN_MAX_FAILED_ATTEMPTS",5)))
    window=max(1,int(current_app.config.get("JOIN_RATE_LIMIT_WINDOW_SECONDS",300)))
    recent=db().execute("SELECT COUNT(*) FROM join_attempts WHERE user_id=? AND attempted_at >= datetime('now', ?)",
                        (session["user_id"],f"-{window} seconds")).fetchone()[0]
    if recent>=max_attempts:
        abort(429,description=f"Too many wrong invite codes. Try again after {window} seconds.")
    t=db().execute("SELECT * FROM teams WHERE id=?",(team_id,)).fetchone()
    stored=(t["invite_code"] or "") if t else ""
    # F-07: constant-time comparison, and an empty stored code can never match
    if not t or not stored or not hmac.compare_digest(stored.encode(),code.encode()):
        db().execute("INSERT INTO join_attempts(user_id,team_id) VALUES(?,?)",(session["user_id"],team_id))
        db().commit(); flash("Invalid invite."); return redirect("/dashboard")
    db().execute("INSERT OR IGNORE INTO members(team_id,user_id) VALUES(?,?)",(team_id,session["user_id"]))
    db().commit(); return redirect(f"/team/{team_id}")

@app.route("/profile",methods=["GET","POST"])
@login_required
def profile():
    if request.method=="POST":
        email=request.form.get("email","")
        db().execute("UPDATE users SET email=? WHERE id=?",(email,session["user_id"]))
        db().commit(); flash("Profile updated."); return redirect("/profile")
    u=db().execute("SELECT * FROM users WHERE id=?",(session["user_id"],)).fetchone()
    return page("""<h1>Profile</h1><form method=post><label>Email</label><input name=email value="{{u.email}}">
      <button>Save</button></form>""",u=u)

@app.route("/challenge-file/<path:filename>")
@login_required
def challenge_file(filename):
    path = safe_join(app.config["UPLOAD_FOLDER"], filename)  # F-04: None if it escapes the folder
    if path is None: abort(404)
    # F-04: resolve symlinks, then make sure the real file is still inside the real uploads folder
    root = os.path.realpath(app.config["UPLOAD_FOLDER"])
    real = os.path.realpath(path)
    try:
        inside = os.path.commonpath([root, real]) == root
    except ValueError:  # e.g. different drives on Windows
        inside = False
    if not inside or not os.path.isfile(real): abort(404)
    return send_file(real, as_attachment=True, download_name=os.path.basename(path))

@app.route("/search")
@login_required
def search():
    q = request.args.get("q", "").strip()
    if len(q) > 100:
        abort(400, description="Search query is too long (maximum 100 characters).")
    sql = """
        SELECT id, title, category, points
        FROM challenges
        WHERE title LIKE ? OR category LIKE ?
        ORDER BY title
        LIMIT 100
    """
    pattern = f"%{q}%"
    rows = db().execute(sql, (pattern, pattern)).fetchall()
    return page("""
        <h1>Search</h1>
        <form method="get">
          <input name="q" value="{{ q }}">
          <button type="submit">Search</button>
        </form>
        <ul>
        {% for result in results %}
          <li><a href="/challenge/{{ result.id }}">{{ result.title }}</a></li>
        {% endfor %}
        </ul>
    """, q=q, results=rows)

@app.route("/manage")
@role_required("admin","author")
def manage():
    rows = db().execute("SELECT * FROM challenges").fetchall()
    return page("""
        <h1>Challenge Management</h1>
        <a href="/manage/new">New challenge</a>
        <ul>
        {% for challenge in challenges %}
          <li>{{ challenge.title }} · {{ challenge.points }} points</li>
        {% endfor %}
        </ul>
    """, challenges=rows)

@app.route("/manage/new",methods=["GET","POST"])
@role_required("admin","author")
def new_challenge():
    if request.method=="POST":
        f=request.files.get("file"); filename=None
        if f and f.filename:
            safe = secure_filename(f.filename)  # F-04: strip any path components
            if "." not in safe or safe.rsplit(".", 1)[1].lower() not in ALLOWED_EXTENSIONS:
                abort(400)
            filename = uuid.uuid4().hex[:8] + "_" + safe  # F-04: never overwrite existing files
            f.save(os.path.join(app.config["UPLOAD_FOLDER"], filename))
        db().execute("""INSERT INTO challenges(competition_id,title,category,description,points,flag_hash,hint,file_name,is_published)
          VALUES(1,?,?,?,?,?,?,?,1)""",
          (request.form.get("title"),request.form.get("category"),request.form.get("description"),
           request.form.get("points",100,type=int),generate_password_hash(request.form.get("flag","")),
           request.form.get("hint"),filename))
        db().commit(); return redirect("/manage")
    return page("""<h1>New challenge</h1><form method=post enctype=multipart/form-data>
      <label>Title</label><input name=title><label>Category</label><input name=category>
      <label>Description</label><textarea name=description></textarea><label>Points</label><input name=points type=number>
      <label>Flag</label><input name=flag><label>Hint</label><textarea name=hint></textarea>
      <label>Challenge file</label><input name=file type=file><button>Create</button></form>""")

@app.route("/manage/announcement",methods=["POST"])
@role_required("admin","author")
def announcement():
    db().execute("INSERT INTO announcements(author_id,title,body) VALUES(?,?,?)",
                 (session["user_id"],request.form.get("title",""),request.form.get("body","")))
    db().commit(); return redirect("/dashboard")

@app.route("/api/me")
@login_required
def api_me():
    u=db().execute("SELECT id,username,email,role FROM users WHERE id=?",(session["user_id"],)).fetchone()
    return jsonify(dict(u))

@app.route("/api/challenge/<int:cid>")
@login_required
def api_challenge(cid):
    c=db().execute("SELECT id,competition_id,title,category,description,points,hint,file_name,is_published FROM challenges WHERE id=?",(cid,)).fetchone()
    # F-07: players only see published challenges; admin/author may see drafts. flag_hash is never returned.
    role=db().execute("SELECT role FROM users WHERE id=?",(session["user_id"],)).fetchone()
    is_staff=bool(role) and role["role"] in ("admin","author")
    if not c or (not c["is_published"] and not is_staff): abort(404)
    data=dict(c)
    if not is_staff: data.pop("is_published")
    return jsonify(data)

@app.route("/api/team/<int:tid>/activity")
@login_required
def api_team_activity(tid):
    # F-06: members only (admins too); never return the submitted flag text.
    if not can_view_team(tid): abort(404)
    rows=db().execute("""SELECT submissions.id,users.username,submissions.challenge_id,
      submissions.is_correct,submissions.submitted_at FROM submissions JOIN users
      ON users.id=submissions.user_id WHERE submissions.team_id=? ORDER BY submissions.id DESC""",(tid,)).fetchall()
    return jsonify([dict(r) for r in rows])

if __name__=="__main__":
    with app.app_context(): setup()
    app.run(host="127.0.0.1",port=5000,debug=True)