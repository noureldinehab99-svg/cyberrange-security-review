"""F-09: SQL injection resistance and safe search-result rendering work together."""

from conftest import login_as
from app import setup, db


def _init(app):
    with app.app_context():
        setup()


def test_search_sqli_payload_does_not_expand_result_set(app, client):
    _init(app)
    login_as(client, "maya")
    response = client.get("/search", query_string={"q": "%' OR 1=1 --"})
    assert response.status_code == 200
    body = response.get_data(as_text=True)
    assert "Cookie Crumbs" not in body
    assert "Team Spirit" not in body
    assert "The Scorekeeper" not in body


def test_normal_search_still_returns_matching_challenges(app, client):
    _init(app)
    login_as(client, "maya")
    response = client.get("/search", query_string={"q": "Cookie"})
    assert response.status_code == 200
    assert "Cookie Crumbs" in response.get_data(as_text=True)


def test_search_query_length_is_bounded(app, client):
    _init(app)
    login_as(client, "maya")
    response = client.get("/search", query_string={"q": "x" * 101})
    assert response.status_code == 400


def test_search_results_are_capped(app, client):
    _init(app)
    login_as(client, "maya")
    with app.app_context():
        for index in range(105):
            db().execute(
                "INSERT INTO challenges(competition_id,title,category,description,points,flag_hash,hint,is_published) "
                "VALUES(1,?,?,?,?,?,?,1)",
                (f"Bulk search item {index}", "Test", "No secret", 1,
                 "test-hash", "test-hint"),
            )
        db().commit()
    response = client.get("/search", query_string={"q": "Bulk search item"})
    body = response.get_data(as_text=True)
    assert response.status_code == 200
    assert body.count("<li>") == 100


def test_search_escapes_user_query_and_result_titles(app, client):
    _init(app)
    with app.app_context():
        db().execute(
            "UPDATE challenges SET title=? WHERE id=1",
            ("<svg onload=alert(1)>",),
        )
        db().commit()
    login_as(client, "maya")
    payload = "<svg onload=alert(1)>"
    response = client.get("/search", query_string={"q": payload})
    assert response.status_code == 200
    body = response.get_data(as_text=True)
    assert 'value="&lt;svg onload=alert(1)&gt;"' in body
    assert "<svg onload=alert(1)>" not in body
    assert "&lt;svg onload=alert(1)&gt;" in body
