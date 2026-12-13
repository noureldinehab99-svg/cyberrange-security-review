"""F-08: untrusted page data must never be recompiled as Jinja or emitted as raw HTML."""

from conftest import login_as
from app import db, setup


def _init(app):
    with app.app_context():
        setup()


def test_search_expression_is_rendered_as_text_not_evaluated(app, client):
    _init(app)
    login_as(client, "maya")

    response = client.get("/search?q=%7B%7B7*7%7D%7D")

    assert response.status_code == 200
    body = response.get_data(as_text=True)
    assert "{{7*7}}" in body
    assert "49" not in body


def test_challenge_description_is_html_escaped(app, client):
    _init(app)
    with app.app_context():
        db().execute(
            "UPDATE challenges SET description=? WHERE id=1",
            ("<script>alert('xss')</script> {{7*7}}",),
        )
        db().commit()
    login_as(client, "maya")

    response = client.get("/challenge/1")

    assert response.status_code == 200
    body = response.get_data(as_text=True)
    assert "&lt;script&gt;" in body
    assert "<script>alert('xss')</script>" not in body
    assert "{{7*7}}" in body
    assert "49" not in body


def test_dashboard_escapes_stored_announcement_content(app, client):
    _init(app)
    with app.app_context():
        db().execute(
            "INSERT INTO announcements(author_id,title,body) VALUES(?,?,?)",
            (1, "<img src=x onerror=alert(1)> {{7*7}}",
             "<script>alert('stored-xss')</script> {{7*7}}"),
        )
        db().commit()
    login_as(client, "maya")

    response = client.get("/dashboard")

    assert response.status_code == 200
    body = response.get_data(as_text=True)
    assert "&lt;img" in body and "&lt;script&gt;" in body
    assert "<script>alert('stored-xss')</script>" not in body
    assert "{{7*7}}" in body
    assert "49" not in body


def test_team_page_escapes_team_name_and_member_name(app, client):
    _init(app)
    with app.app_context():
        db().execute(
            "UPDATE teams SET name=? WHERE id=1",
            ("NullPointers <svg onload=alert(1)>",),
        )
        db().execute(
            "UPDATE users SET username=? WHERE id=2",
            ("maya <img src=x onerror=alert(1)>",),
        )
        db().commit()
    login_as(client, "maya")

    response = client.get("/team/1")

    assert response.status_code == 200
    body = response.get_data(as_text=True)
    assert "&lt;svg" in body and "&lt;img" in body
    assert "<svg onload=alert(1)>" not in body
    assert "<img src=x onerror=alert(1)>" not in body


def test_competition_and_management_pages_escape_challenge_data(app, client):
    _init(app)
    with app.app_context():
        db().execute(
            "UPDATE challenges SET title=?, description=? WHERE id=1",
            ("<svg onload=alert(1)> {{7*7}}", "<script>alert(1)</script>"),
        )
        db().commit()
    login_as(client, "maya")

    competition_response = client.get("/competition/1")
    assert competition_response.status_code == 200
    competition_body = competition_response.get_data(as_text=True)
    assert "&lt;svg" in competition_body and "&lt;script&gt;" in competition_body
    assert "<svg onload=alert(1)>" not in competition_body
    assert "{{7*7}}" in competition_body and "49" not in competition_body

    client.get("/logout")
    login_as(client, "sara")
    management_response = client.get("/manage")
    assert management_response.status_code == 200
    management_body = management_response.get_data(as_text=True)
    assert "&lt;svg" in management_body
    assert "<svg onload=alert(1)>" not in management_body
