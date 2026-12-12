# Review comments for Member 3: F-04 PR (path traversal and unrestricted upload)

Written against the F-04 code in the team repository (`new_challenge()` in `app.py`). They are **ready to post**; they have
not been posted from here because that needs a GitHub account. Post them as inline review comments (Files changed, click `+` on the line, then Submit review).

## Comment 1: use the full UUID for stored upload names
**Inline location:** `new_challenge()`, the line `filename = uuid.uuid4().hex[:8] + "_" + safe`.

The stored name uses only the first eight hex characters of the UUID (32 bits). The comment says "never overwrite existing
files", but with a birthday-style collision a second upload that gets the same prefix **and** the same sanitized name would
silently overwrite the first one, because `f.save()` opens the target for writing. Could we use the full `uuid.uuid4().hex`
(128 bits), or create the file exclusively so a collision raises instead of overwriting?

## Comment 2: remove the saved file if the database insert fails
**Inline location:** `new_challenge()`, between `f.save(...)` and `INSERT INTO challenges`.

The file is written before the challenge row is inserted. If the insert or the commit fails (for example a database lock), the
upload stays in `instance/uploads/` and no challenge references it. Could we wrap the insert in `try/except` and delete the newly
saved file on failure (and roll back), so failed requests do not leave orphan files that nobody can see or clean up?

## Comment 3 (optional, if you want a third): add a test for the type allow-list
**Inline location:** `tests/test_F04_path_traversal.py`.

The fix rejects extensions outside `ALLOWED_EXTENSIONS`; a test that uploads `shell.php` and `evil.txt.exe` and expects HTTP 400
would stop a later refactor from silently loosening the allow-list.
