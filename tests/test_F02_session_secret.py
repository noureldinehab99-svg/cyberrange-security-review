import os
import subprocess
import sys
from pathlib import Path

from flask import Flask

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


def test_app_refuses_to_start_without_secret_key():
    env = os.environ.copy()
    env.pop("SECRET_KEY", None)

    project_root = Path(__file__).resolve().parents[1]

    result = subprocess.run(
        [sys.executable, "-c", "import app"],
        cwd=project_root,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode != 0
    assert "SECRET_KEY environment variable must be set." in result.stderr