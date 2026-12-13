"""Regression tests for F-05: team solve uniqueness, rate limiting and scoring."""
from concurrent.futures import ThreadPoolExecutor

import pytest

from conftest import login_as


def _submit(client, challenge_id=1, flag="flag{cookie_crumbs}"):
    return client.post(f"/submit/{challenge_id}", data={"flag": flag})


def _count(app, sql, params=()):
    with app.app_context():
        conn = __import__("sqlite3").connect(app.config["DATABASE"])
        try:
            return conn.execute(sql, params).fetchone()[0]
        finally:
            conn.close()


def _add_second_member(app):
    import sqlite3
    # Ensure before_request has created the test schema before direct SQL setup.
    app.test_client().get("/login")
    conn = sqlite3.connect(app.config["DATABASE"])
    try:
        conn.execute("INSERT OR IGNORE INTO members(team_id,user_id,member_role) VALUES(1,3,'member')")
        conn.commit()
    finally:
        conn.close()


def test_correct_flag_records_submission_and_awards_points_once(client, app):
    login_as(client, "maya")
    response = _submit(client)
    assert response.status_code == 302
    assert _count(app, "SELECT COUNT(*) FROM submissions WHERE challenge_id=1 AND is_correct=1") == 1
    assert _count(app, "SELECT SUM(points_awarded) FROM solves WHERE team_id=1 AND challenge_id=1") == 100


def test_repeated_correct_flag_does_not_duplicate_solve_or_points(client, app):
    login_as(client, "maya")
    _submit(client)
    _submit(client)
    # Decision: repeated correct submissions for an already solved challenge are ignored (not recorded).
    assert _count(app, "SELECT COUNT(*) FROM submissions WHERE challenge_id=1 AND is_correct=1") == 1
    assert _count(app, "SELECT COUNT(*) FROM solves WHERE team_id=1 AND challenge_id=1") == 1
    assert _count(app, "SELECT SUM(points_awarded) FROM solves WHERE team_id=1 AND challenge_id=1") == 100


def test_second_member_of_same_team_cannot_score_same_challenge(client, app):
    _add_second_member(app)
    login_as(client, "maya")
    _submit(client)
    client.get("/logout")
    login_as(client, "omar")
    _submit(client)
    assert _count(app, "SELECT COUNT(*) FROM solves WHERE team_id=1 AND challenge_id=1") == 1


def test_incorrect_flag_is_logged_without_points(client, app):
    login_as(client, "maya")
    _submit(client, flag="flag{wrong}")
    assert _count(app, "SELECT COUNT(*) FROM submissions WHERE is_correct=0") == 1
    assert _count(app, "SELECT COUNT(*) FROM solves") == 0


def test_failed_guess_limit_returns_429_after_configured_attempts(client, app):
    app.config["FLAG_MAX_FAILED_ATTEMPTS"] = 2
    login_as(client, "maya")
    assert _submit(client, flag="wrong-1").status_code == 302
    assert _submit(client, flag="wrong-2").status_code == 302
    assert _submit(client, flag="wrong-3").status_code == 429
    assert _count(app, "SELECT COUNT(*) FROM submissions WHERE is_correct=0") == 2


def test_failed_guess_limit_is_shared_by_team_members(client, app):
    app.config["FLAG_MAX_FAILED_ATTEMPTS"] = 1
    _add_second_member(app)
    login_as(client, "maya")
    assert _submit(client, flag="wrong").status_code == 302
    client.get("/logout")
    login_as(client, "omar")
    assert _submit(client, flag="flag{cookie_crumbs}").status_code == 429
    assert _count(app, "SELECT COUNT(*) FROM solves") == 0


def test_empty_flag_is_rejected_without_submission(client, app):
    login_as(client, "maya")
    assert _submit(client, flag="   ").status_code == 302
    assert _count(app, "SELECT COUNT(*) FROM submissions") == 0


def test_unpublished_challenge_cannot_be_submitted(client, app):
    login_as(client, "maya")
    assert _submit(client, challenge_id=3, flag="flag{teams_need_boundaries}").status_code == 404
    assert _count(app, "SELECT COUNT(*) FROM submissions") == 0


def test_user_without_team_cannot_submit(client, app):
    login_as(client, "sara")
    assert _submit(client).status_code == 302
    assert _count(app, "SELECT COUNT(*) FROM submissions") == 0


def test_leaderboard_is_scoped_to_requested_competition(client, app):
    import sqlite3
    client.get("/login")  # create the isolated test database/schema
    conn = sqlite3.connect(app.config["DATABASE"])
    conn.execute("INSERT INTO competitions(id,name,description,status) VALUES(2,'Other CTF','Other','open')")
    conn.execute("""INSERT INTO challenges(id,competition_id,title,category,description,points,flag_hash,is_published)
                    VALUES(5,2,'Other challenge','Web','desc',999,'not-used',1)""")
    conn.execute("INSERT INTO solves(team_id,challenge_id,points_awarded) VALUES(1,5,999)")
    conn.commit()
    conn.close()
    login_as(client, "maya")
    winter = client.get("/leaderboard/1").get_data(as_text=True)
    other = client.get("/leaderboard/2").get_data(as_text=True)
    assert "999" not in winter
    assert "999" in other
    assert "NullPointers" in winter  # teams with no solves in this competition remain visible


def test_unknown_competition_leaderboard_returns_404(client):
    login_as(client, "maya")
    assert client.get("/leaderboard/999").status_code == 404


def test_concurrent_correct_submissions_create_one_solve(app):
    _add_second_member(app)

    def submit_as(username):
        client = app.test_client()
        login_as(client, username)
        return _submit(client).status_code

    with ThreadPoolExecutor(max_workers=2) as pool:
        statuses = list(pool.map(submit_as, ["maya", "omar"]))
    assert statuses == [302, 302]
    assert _count(app, "SELECT COUNT(*) FROM solves WHERE team_id=1 AND challenge_id=1") == 1
    # The second request waits for the lock, sees the solve and is ignored: one submission, one solve.
    assert _count(app, "SELECT COUNT(*) FROM submissions WHERE team_id=1 AND challenge_id=1 AND is_correct=1") == 1


def test_overlong_flag_is_rejected(client, app):
    login_as(client, "maya")
    assert _submit(client, flag="x" * 251).status_code == 400
    assert _count(app, "SELECT COUNT(*) FROM submissions") == 0


def test_legacy_duplicate_solves_are_deduplicated_and_indexed(app):
    import sqlite3
    app.test_client().get("/login")  # create the isolated test database/schema
    conn = sqlite3.connect(app.config["DATABASE"])
    conn.execute("DROP INDEX uq_solves_team_challenge")
    conn.execute("INSERT INTO solves(team_id,challenge_id,points_awarded) VALUES(1,1,100)")
    conn.execute("INSERT INTO solves(team_id,challenge_id,points_awarded) VALUES(1,1,100)")
    conn.commit()
    conn.close()
    # setup() is called at the beginning of each request and performs the migration.
    client = app.test_client()
    login_as(client, "maya")
    client.get("/dashboard")
    assert _count(app, "SELECT COUNT(*) FROM solves WHERE team_id=1 AND challenge_id=1") == 1
    assert _count(app, "SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name='uq_solves_team_challenge'") == 1


def test_eight_repeated_correct_submissions_record_one_submission_and_one_solve(client, app):
    login_as(client, "maya")
    for _ in range(8):
        assert _submit(client).status_code == 302
    assert _count(app, "SELECT COUNT(*) FROM submissions WHERE team_id=1 AND challenge_id=1") == 1
    assert _count(app, "SELECT COUNT(*) FROM solves WHERE team_id=1 AND challenge_id=1") == 1
    assert _count(app, "SELECT SUM(points_awarded) FROM solves WHERE team_id=1 AND challenge_id=1") == 100


def test_repeated_correct_submission_tells_the_player_it_is_already_solved(client, app):
    login_as(client, "maya")
    _submit(client)
    response = client.post("/submit/1", data={"flag": "flag{cookie_crumbs}"}, follow_redirects=True)
    assert "already solved" in response.get_data(as_text=True)


def test_any_submission_after_the_team_solved_is_ignored_and_not_counted_as_a_guess(client, app):
    app.config["FLAG_MAX_FAILED_ATTEMPTS"] = 1
    login_as(client, "maya")
    _submit(client)
    for _ in range(3):
        assert _submit(client, flag="wrong-after-solve").status_code == 302  # never 429
    assert _count(app, "SELECT COUNT(*) FROM submissions WHERE team_id=1 AND challenge_id=1") == 1
    assert _count(app, "SELECT COUNT(*) FROM submissions WHERE team_id=1 AND challenge_id=1 AND is_correct=0") == 0


def test_teammate_repeating_the_solved_flag_is_ignored(client, app):
    _add_second_member(app)
    login_as(client, "maya")
    _submit(client)
    client.get("/logout")
    login_as(client, "omar")
    _submit(client)
    assert _count(app, "SELECT COUNT(*) FROM submissions WHERE team_id=1 AND challenge_id=1") == 1
    assert _count(app, "SELECT COUNT(*) FROM solves WHERE team_id=1 AND challenge_id=1") == 1


def test_other_challenge_can_still_be_solved_after_the_first(client, app):
    login_as(client, "maya")
    _submit(client)
    _submit(client, challenge_id=2, flag="flag{wrong}")  # a different challenge is not blocked
    assert _count(app, "SELECT COUNT(*) FROM submissions WHERE team_id=1 AND challenge_id=2") == 1


@pytest.mark.parametrize("status", ["closed", "draft"])
def test_submission_to_a_non_open_competition_returns_404_and_records_nothing(client, app, status):
    import sqlite3
    client.get("/login")  # create the isolated test database/schema
    conn = sqlite3.connect(app.config["DATABASE"])
    try:
        conn.execute("UPDATE competitions SET status=? WHERE id=1", (status,))
        conn.commit()
    finally:
        conn.close()
    login_as(client, "maya")
    assert _submit(client).status_code == 404
    assert _submit(client, flag="wrong").status_code == 404
    assert _count(app, "SELECT COUNT(*) FROM submissions") == 0
    assert _count(app, "SELECT COUNT(*) FROM solves") == 0
