import pytest
from app import app as flask_app

PASSWORDS = {
    "admin": "AdminPass!2026",
    "maya": "MayaPass!2026",
    "omar": "OmarPass!2026",
    "sara": "SaraPass!2026",
}


@pytest.fixture
def app(tmp_path):
    """Flask app using a fresh temporary SQLite database for each test."""
    flask_app.config.update(
        TESTING=True,
        SECRET_KEY="test-only-secret",
        DATABASE=str(tmp_path / "test.sqlite"),
    )
    return flask_app


@pytest.fixture
def client(app):
    return app.test_client()


def login_as(client, username):
    """Log the test client in as admin / maya / omar / sara."""
    return client.post(
        "/login",
        data={"identity": username, "password": PASSWORDS[username]},
    )