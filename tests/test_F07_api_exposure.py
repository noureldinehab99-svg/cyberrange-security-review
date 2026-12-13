"""F-07: /api/challenge must not leak secrets or drafts; /team/join must limit invite-code guessing."""
from conftest import login_as
from app import setup


def _init(app):
    with app.app_context():
        setup()


# ---- /api/challenge -------------------------------------------------------
def test_api_challenge_never_returns_flag_hash(app, client):
    _init(app)
    login_as(client, "omar")
    r = client.get("/api/challenge/1")
    assert r.status_code == 200
    body = r.get_data(as_text=True)
    assert "flag_hash" not in body and "scrypt:" not in body


def test_api_challenge_hides_unpublished_from_players(app, client):
    _init(app)
    login_as(client, "omar")
    assert client.get("/api/challenge/3").status_code == 404  # unpublished
    assert client.get("/api/challenge/999").status_code == 404  # missing: same answer


def test_api_challenge_staff_can_see_drafts_but_no_hash(app, client):
    _init(app)
    for who in ("sara", "admin"):
        client.get("/logout")
        login_as(client, who)
        r = client.get("/api/challenge/3")
        assert r.status_code == 200
        assert "flag_hash" not in r.get_data(as_text=True)


def test_api_challenge_published_fields_still_work(app, client):
    _init(app)
    login_as(client, "omar")
    data = client.get("/api/challenge/1").get_json()
    assert data["title"] == "Cookie Crumbs" and data["points"] == 100


def test_api_challenge_requires_login(app, client):
    _init(app)
    assert client.get("/api/challenge/1").status_code == 302


# ---- /team/join -----------------------------------------------------------
def test_join_with_correct_code_still_works(app, client):
    _init(app)
    login_as(client, "omar")
    r = client.post("/team/join", data={"team_id": 1, "invite_code": "NULL-2026"})
    assert r.status_code == 302 and r.headers["Location"].endswith("/team/1")
    assert client.get("/team/1").status_code in (200, 404)  # 200 once F-06 is merged


def test_invite_code_guessing_is_rate_limited(app, client):
    _init(app)
    login_as(client, "omar")
    codes = [client.post("/team/join", data={"team_id": 1, "invite_code": f"BAD-{i}"}).status_code for i in range(8)]
    assert codes[:5] == [302] * 5
    assert codes[5:] == [429] * 3


def test_correct_code_is_refused_while_locked_out(app, client):
    _init(app)
    login_as(client, "omar")
    for i in range(5):
        client.post("/team/join", data={"team_id": 1, "invite_code": f"BAD-{i}"})
    assert client.post("/team/join", data={"team_id": 1, "invite_code": "NULL-2026"}).status_code == 429


def test_limit_is_per_user_not_global(app, client):
    _init(app)
    login_as(client, "omar")
    for i in range(6):
        client.post("/team/join", data={"team_id": 1, "invite_code": f"BAD-{i}"})
    client.get("/logout")
    login_as(client, "maya")
    r = client.post("/team/join", data={"team_id": 2, "invite_code": "PACKET-2026"})
    assert r.status_code == 302


def test_guessing_across_different_teams_shares_one_budget(app, client):
    _init(app)
    login_as(client, "omar")
    statuses = [client.post("/team/join", data={"team_id": 1 + (i % 2), "invite_code": f"BAD-{i}"}).status_code for i in range(7)]
    assert statuses[-1] == 429


def test_empty_code_never_matches(app, client):
    _init(app)
    with app.app_context():
        from app import db
        db().execute("UPDATE teams SET invite_code='' WHERE id=1"); db().commit()
    login_as(client, "omar")
    client.post("/team/join", data={"team_id": 1, "invite_code": ""})
    with app.app_context():
        from app import db
        assert db().execute("SELECT 1 FROM members WHERE team_id=1 AND user_id=3").fetchone() is None