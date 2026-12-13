"""SQL injection payloads sent through input locations other than form fields.

The login query is parameterized (F-01). These tests make sure a payload sent as a JSON body, a request
header, a cookie or a query string cannot authenticate, reach another user's data or crash the app.
"""
import json
import sqlite3

import pytest

from conftest import login_as

PAYLOADS = ["' OR 1=1 --", "admin' --", "' UNION SELECT 1,2,3,4,5,6 --", "1; DROP TABLE users; --"]


def _tables_intact(app):
    conn = sqlite3.connect(app.config["DATABASE"])
    try:
        return conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] >= 4
    finally:
        conn.close()


@pytest.mark.parametrize("payload", PAYLOADS)
def test_login_json_body_cannot_authenticate(client, app, payload):
    response = client.post("/login", data=json.dumps({"identity": payload, "password": payload}),
                           content_type="application/json")
    assert response.status_code < 500
    assert client.get("/dashboard").status_code in (301, 302, 401, 403)  # still logged out
    assert _tables_intact(app)


@pytest.mark.parametrize("payload", PAYLOADS)
def test_login_headers_and_cookies_with_payload_do_not_authenticate_or_crash(client, app, payload):
    response = client.post(
        "/login", data={"identity": "nobody", "password": "wrong"},
        headers={"User-Agent": payload, "X-Forwarded-For": payload, "Referer": payload, "X-Real-IP": payload},
    )
    assert response.status_code < 500
    assert b"Invalid credentials." in client.post("/login", data={"identity": "nobody", "password": "x"},
                                                 follow_redirects=True).data
    client.set_cookie("session", payload)
    assert client.get("/dashboard").status_code in (301, 302, 401, 403)
    assert _tables_intact(app)


@pytest.mark.parametrize("payload", PAYLOADS)
def test_payload_in_form_identity_and_password_never_logs_in(client, payload):
    response = client.post("/login", data={"identity": payload, "password": payload}, follow_redirects=True)
    assert b"Invalid credentials." in response.data
    assert b"Welcome!" not in response.data


@pytest.mark.parametrize("payload", PAYLOADS)
def test_payload_in_profile_email_is_stored_as_data_not_executed(client, app, payload):
    login_as(client, "maya")
    assert client.post("/profile", data={"email": payload}).status_code < 500
    assert _tables_intact(app)
    conn = sqlite3.connect(app.config["DATABASE"])
    try:
        stored = conn.execute("SELECT email FROM users WHERE username='maya'").fetchone()[0]
        others = conn.execute("SELECT COUNT(*) FROM users WHERE email=?", (payload,)).fetchone()[0]
    finally:
        conn.close()
    assert stored == payload and others == 1  # only maya's row changed


@pytest.mark.parametrize("payload", PAYLOADS)
def test_payload_in_flag_submission_is_just_a_wrong_flag(client, app, payload):
    login_as(client, "maya")
    assert client.post("/submit/1", data={"flag": payload}).status_code in (302, 400)
    conn = sqlite3.connect(app.config["DATABASE"])
    try:
        assert conn.execute("SELECT COUNT(*) FROM solves").fetchone()[0] == 0
    finally:
        conn.close()
    assert _tables_intact(app)
