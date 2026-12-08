
from flask import Flask

from app import app


OLD_SECRET_KEY = "cyberrange-dev-secret-change-me"


def test_forged_session_signed_with_old_secret_is_rejected(client):
    attacker_app = Flask(__name__)
    attacker_app.config["SECRET_KEY"] = OLD_SECRET_KEY

    serializer = attacker_app.session_interface.get_signing_serializer(
        attacker_app
    )
    forged_cookie = serializer.dumps({"user_id": 1})

    client.set_cookie("session", forged_cookie)

    response = client.get("/dashboard", follow_redirects=False)

    assert response.status_code == 302
    assert response.location.endswith("/login")
