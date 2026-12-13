"""Harmless local reproduction for F-04 (path traversal on download and upload).

Run from the repository root: python docs/findings/evidence/F-04/repro_f04.py
It uses a temporary folder, so it never touches your real database or uploads.

The committed regression-test evidence is available in:
- docs/findings/evidence/F-04/F-04-test-before.txt
- docs/findings/evidence/F-04/F-04-test-after.txt

This script demonstrates the vulnerability and its remediation.
Its console output is not stored separately in the repository.
"""
import io
import os
import sys
import tempfile

sys.path.insert(0, os.getcwd())
os.environ.setdefault("SECRET_KEY", "repro-only-secret")
from app import app  # noqa: E402

tmp = tempfile.mkdtemp()
app.config.update(TESTING=True, DATABASE=os.path.join(tmp, "cyberrange.sqlite"),
                  UPLOAD_FOLDER=os.path.join(tmp, "uploads"))
os.makedirs(app.config["UPLOAD_FOLDER"])
with open(os.path.join(tmp, "secret.txt"), "w") as fh:        # file I created, OUTSIDE uploads
    fh.write("TOP-SECRET-OUTSIDE-UPLOADS")
with open(os.path.join(app.config["UPLOAD_FOLDER"], "ok.txt"), "w") as fh:
    fh.write("hello")

client = app.test_client()
client.post("/login", data={"identity": "maya", "password": "MayaPass!2026"})  # a PLAYER
print("== Download side: logged in as maya (player) ==")
for url in ["/challenge-file/ok.txt", "/challenge-file/../secret.txt",
            "/challenge-file/%2e%2e/secret.txt", "/challenge-file/../cyberrange.sqlite"]:
    r = client.get(url)
    print(f"GET {url:45} -> {r.status_code}  body starts: {r.data[:28]!r}")

client.get("/logout")
client.post("/login", data={"identity": "sara", "password": "SaraPass!2026"})  # an AUTHOR
print("\n== Upload side: logged in as sara (author), filename '../pwned.txt' ==")
r = client.post("/manage/new", content_type="multipart/form-data",
                data={"title": "t", "category": "c", "description": "d", "points": "1", "flag": "f",
                      "hint": "h", "file": (io.BytesIO(b"harmless test content"), "../pwned.txt")})
print(f"POST /manage/new -> {r.status_code}")
print("File written OUTSIDE the uploads folder:", os.path.exists(os.path.join(tmp, "pwned.txt")))
