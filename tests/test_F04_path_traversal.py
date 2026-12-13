"""F-04: user-controlled file names must never reach outside instance/uploads."""
import io
import os
import pytest
from conftest import login_as


@pytest.fixture
def uploads(app, tmp_path, monkeypatch):
    """Isolated upload folder, plus 'secret' files that live OUTSIDE it."""
    folder = tmp_path / "uploads"
    folder.mkdir()
    (folder / "ok.txt").write_text("hello challenge file")
    (tmp_path / "secret.txt").write_text("TOP-SECRET-OUTSIDE-UPLOADS")
    monkeypatch.setitem(app.config, "UPLOAD_FOLDER", str(folder))
    return folder


def _create_challenge(client, filename, content=b"data"):
    return client.post(
        "/manage/new",
        data={"title": "t", "category": "c", "description": "d", "points": "10",
              "flag": "flag{x}", "hint": "h", "file": (io.BytesIO(content), filename)},
        content_type="multipart/form-data",
    )


# ---- download side -------------------------------------------------------------
def test_legitimate_challenge_file_still_downloads(client, uploads):
    login_as(client, "maya")
    r = client.get("/challenge-file/ok.txt")
    assert r.status_code == 200
    assert r.data == b"hello challenge file"
    assert "attachment" in r.headers["Content-Disposition"]


@pytest.mark.parametrize("url", [
    "/challenge-file/../secret.txt",
    "/challenge-file/%2e%2e/secret.txt",
    "/challenge-file/..%2fsecret.txt",
    "/challenge-file/sub/../../secret.txt",
    "/challenge-file/../test.sqlite",  # the application database
])
def test_download_path_traversal_is_rejected(client, uploads, url):
    login_as(client, "maya")
    r = client.get(url)
    assert r.status_code in (400, 404)
    assert b"TOP-SECRET-OUTSIDE-UPLOADS" not in r.data
    assert b"SQLite format" not in r.data


def test_anonymous_user_cannot_download(client, uploads):
    r = client.get("/challenge-file/ok.txt")
    assert r.status_code == 302 and "/login" in r.headers["Location"]


# ---- upload side ---------------------------------------------------------------
def test_upload_filename_cannot_escape_upload_folder(client, uploads, tmp_path):
    login_as(client, "sara")  # author
    r = _create_challenge(client, "../pwned.txt")
    assert r.status_code == 302
    assert not (tmp_path / "pwned.txt").exists()          # nothing written outside
    saved = [p.name for p in uploads.iterdir() if p.name != "ok.txt"]
    assert len(saved) == 1 and saved[0].endswith("pwned.txt")  # stored inside, sanitised


@pytest.mark.parametrize("name", ["shell.php", "page.html", "noextension", "evil.svg"])
def test_upload_with_disallowed_type_is_rejected(client, uploads, name):
    login_as(client, "sara")
    r = _create_challenge(client, name)
    assert r.status_code == 400
    assert [p.name for p in uploads.iterdir()] == ["ok.txt"]


def test_same_filename_does_not_overwrite_existing_file(client, uploads):
    login_as(client, "sara")
    _create_challenge(client, "ok.txt", b"attacker replacement")
    assert (uploads / "ok.txt").read_text() == "hello challenge file"


def test_upload_size_limit_is_configured(app):
    limit = app.config.get("MAX_CONTENT_LENGTH")
    assert limit is not None and limit <= 50 * 1024 * 1024


def test_symlink_inside_uploads_pointing_outside_is_rejected(client, uploads, tmp_path):
    link = uploads / "link.txt"
    try:
        os.symlink(tmp_path / "secret.txt", link)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks are not available on this system")
    login_as(client, "maya")
    r = client.get("/challenge-file/link.txt")
    assert r.status_code == 404
    assert b"TOP-SECRET-OUTSIDE-UPLOADS" not in r.data