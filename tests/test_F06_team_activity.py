"""F-06: team data must only be visible to members of that team (or an admin)."""
from conftest import login_as
from app import setup


def _prepare(app, client):
    with app.app_context():
        setup()
    login_as(client, "maya")  # maya is in team 1 (NullPointers)
    client.post("/submit/1", data={"flag": "flag{cookie_crumbs}"})
    client.get("/logout")


def test_outsider_cannot_read_other_team_activity(app, client):
    _prepare(app, client)
    login_as(client, "omar")  # omar is in team 2, not team 1
    r = client.get("/api/team/1/activity")
    assert r.status_code == 404
    assert "flag{" not in r.get_data(as_text=True)


def test_outsider_cannot_open_other_team_page(app, client):
    _prepare(app, client)
    login_as(client, "omar")
    assert client.get("/team/1").status_code == 404


def test_unknown_team_looks_the_same_as_forbidden_team(app, client):
    _prepare(app, client)
    login_as(client, "omar")
    assert client.get("/api/team/999/activity").status_code == client.get("/api/team/1/activity").status_code


def test_member_can_read_own_team_activity_without_flag_text(app, client):
    _prepare(app, client)
    login_as(client, "maya")
    r = client.get("/api/team/1/activity")
    assert r.status_code == 200
    data = r.get_json()
    assert len(data) == 1 and data[0]["username"] == "maya" and data[0]["is_correct"] == 1
    assert "submitted_flag" not in data[0]
    assert "flag{" not in r.get_data(as_text=True)


def test_member_can_open_own_team_page(app, client):
    _prepare(app, client)
    login_as(client, "maya")
    assert client.get("/team/1").status_code == 200


def test_admin_can_read_any_team(app, client):
    _prepare(app, client)
    login_as(client, "admin")
    assert client.get("/api/team/1/activity").status_code == 200
    assert client.get("/team/1").status_code == 200


def test_anonymous_is_redirected_to_login(app, client):
    _prepare(app, client)
    assert client.get("/api/team/1/activity").status_code == 302