
from werkzeug.security import generate_password_hash


def test_login_sql_injection_payload_does_not_authenticate(client):
    response = client.post(
        "/login",
        data={
            "identity": "' OR 1=1 --",
            "password": "AdminPass!2026",
        },
        follow_redirects=True,
    )

    assert b"Invalid credentials." in response.data
    assert b"Dashboard" not in response.data


def test_login_with_valid_credentials_still_works(client):
    response = client.post(
        "/login",
        data={
            "identity": "admin",
            "password": "AdminPass!2026",
        },
        follow_redirects=True,
    )

    assert response.status_code == 200
    assert response.request.path == "/dashboard"
    assert b"Welcome!" in response.data
