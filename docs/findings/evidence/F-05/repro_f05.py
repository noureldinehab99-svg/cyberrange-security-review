"""Reproduce F-05 against the app in the current directory (run from the repository root).

    python docs/findings/evidence/F-05/repro_f05.py

Uses a throw-away SQLite database and the Flask test client, so it never touches instance/cyberrange.sqlite.
Run it once on the commit before the fix and once after, and compare the RESULT lines.
"""
import os
import sqlite3
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.getcwd())
os.environ.setdefault("SECRET_KEY", "repro-only-secret")
from app import app  # noqa: E402

GOOD = "flag{cookie_crumbs}"  # challenge 1, worth 100 points; maya is in team 1 (NullPointers)
DEMO_ACCOUNTS = {"maya": "MayaPass!2026", "omar": "OmarPass!2026"}  # public demo users from the README


def fresh_app():
    path = os.path.join(tempfile.mkdtemp(), "repro.sqlite")
    app.config.update(TESTING=True, DATABASE=path)
    app.test_client().get("/login")  # before_request creates the schema and demo data
    return path


def login(user="maya"):
    client = app.test_client()
    client.post("/login", data={"identity": user, "password": DEMO_ACCOUNTS[user]})
    return client


def query(path, sql, params=()):
    conn = sqlite3.connect(path)
    try:
        return conn.execute(sql, params).fetchone()[0]
    finally:
        conn.close()


def scenario_repeat_correct():
    path = fresh_app()
    client = login()
    for _ in range(5):
        client.post("/submit/1", data={"flag": GOOD})
    solves = query(path, "SELECT COUNT(*) FROM solves WHERE team_id=1 AND challenge_id=1")
    score = query(path, "SELECT COALESCE(SUM(points_awarded),0) FROM solves WHERE team_id=1")
    print(f"RESULT 1 repeat correct x5 -> solve rows={solves}, team score={score} (expected 1 row, 100 points)")


def scenario_concurrent_correct():
    path = fresh_app()
    conn = sqlite3.connect(path)
    conn.execute("INSERT OR IGNORE INTO members(team_id,user_id,member_role) VALUES(1,3,'member')")
    conn.commit(); conn.close()
    clients = [login() for _ in range(5)] + [login("omar") for _ in range(5)]
    # omar belongs to team 1 as well (added above) and team 2 as captain; team 1 sorts first.
    with ThreadPoolExecutor(max_workers=10) as pool:
        list(pool.map(lambda c: c.post("/submit/1", data={"flag": GOOD}), clients))
    solves = query(path, "SELECT COUNT(*) FROM solves WHERE team_id=1 AND challenge_id=1")
    print(f"RESULT 2 concurrent correct x10 -> solve rows for team 1={solves} (expected 1)")


def scenario_guessing():
    path = fresh_app()
    client = login()
    codes = [client.post("/submit/1", data={"flag": f"flag{{guess_{i}}}"}).status_code for i in range(30)]
    stored = query(path, "SELECT COUNT(*) FROM submissions WHERE is_correct=0")
    print(f"RESULT 3 wrong guesses x30 -> status codes: {codes.count(302)}x302 accepted, "
          f"{codes.count(429)}x429 blocked; failed rows stored={stored} (expected 5 accepted, 25 blocked)")


def scenario_leaderboard_scope():
    path = fresh_app()
    conn = sqlite3.connect(path)
    conn.execute("INSERT INTO competitions(id,name,description,status) VALUES(2,'Spring CTF','x','open')")
    conn.execute("INSERT INTO challenges(id,competition_id,title,category,description,points,flag_hash,hint,is_published) "
                 "VALUES(99,2,'Other','Web','d',500,'x','h',1)")
    conn.execute("INSERT INTO solves(team_id,challenge_id,points_awarded) VALUES(1,99,500)")
    conn.commit(); conn.close()
    client = login()
    body = client.get("/leaderboard/1").get_data(as_text=True)
    leaks = "500" in body
    missing = client.get("/leaderboard/999").status_code
    print(f"RESULT 4 leaderboard of competition 1 shows points from competition 2: {leaks} (expected False); "
          f"GET /leaderboard/999 -> HTTP {missing} (expected 404)")


if __name__ == "__main__":
    for run in (scenario_repeat_correct, scenario_concurrent_correct, scenario_guessing, scenario_leaderboard_scope):
        run()
