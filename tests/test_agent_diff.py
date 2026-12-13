import subprocess

import pytest

from security_agent.diff import DiffError, get_changed_lines, overlaps, parse_diff

NEW_FILE = """diff --git a/new_mod.py b/new_mod.py
new file mode 100644
index 0000000..e69de29
--- /dev/null
+++ b/new_mod.py
@@ -0,0 +1,3 @@
+a = 1
+b = 2
+c = 3
"""

DELETED_FILE = """diff --git a/old.py b/old.py
deleted file mode 100644
--- a/old.py
+++ /dev/null
@@ -1,2 +0,0 @@
-x = 1
-y = 2
"""

MODIFIED = """diff --git a/app.py b/app.py
--- a/app.py
+++ b/app.py
@@ -10,0 +11,2 @@ def f():
+one
+two
@@ -30 +32 @@ def g():
-old
+new
@@ -50,2 +51,0 @@ def h():
-gone
-gone
"""

RENAMED = """diff --git a/old_name.py b/new_name.py
similarity index 80%
rename from old_name.py
rename to new_name.py
--- a/old_name.py
+++ b/new_name.py
@@ -4 +4 @@ x
-a = 1
+a = 2
"""

PURE_RENAME = """diff --git a/a.py b/b.py
similarity index 100%
rename from a.py
rename to b.py
"""

IRRELEVANT = """diff --git a/README.md b/README.md
--- a/README.md
+++ b/README.md
@@ -1 +1 @@
-x
+y
diff --git a/requirements.txt b/requirements.txt
--- a/requirements.txt
+++ b/requirements.txt
@@ -2 +2 @@
-Flask==3.1.0
+Flask==3.1.1
"""

TRICKY_CONTENT = """diff --git a/t.py b/t.py
--- a/t.py
+++ b/t.py
@@ -1 +1 @@
--- a comment that looks like a header
+++ b/not_a_header.py
"""


def test_new_file_every_line_changed():
    assert parse_diff(NEW_FILE) == {"new_mod.py": [(1, 3)]}


def test_deleted_file_is_skipped():
    assert parse_diff(DELETED_FILE) == {}


def test_modified_file_ranges_and_pure_deletion_ignored():
    assert parse_diff(MODIFIED) == {"app.py": [(11, 12), (32, 32)]}


def test_renamed_file_reported_under_new_name():
    assert parse_diff(RENAMED) == {"new_name.py": [(4, 4)]}


def test_pure_rename_has_no_changed_lines():
    assert parse_diff(PURE_RENAME) == {}


def test_only_python_and_requirements_are_kept():
    assert parse_diff(IRRELEVANT) == {"requirements.txt": [(2, 2)]}


def test_content_lines_that_look_like_headers_are_not_misparsed():
    assert parse_diff(TRICKY_CONTENT) == {"t.py": [(1, 1)]}


def test_overlaps():
    assert overlaps([(10, 12)], 12, 15)
    assert overlaps([(10, 12)], 8, 10)
    assert not overlaps([(10, 12)], 13, 20)
    assert not overlaps([], 1, 1)


def _git(repo, *args):
    subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@t", *args],
        cwd=repo, check=True, capture_output=True, text=True,
    )


def test_real_git_repo_modify_add_delete_rename(tmp_path):
    _git(tmp_path, "init", "-q")
    (tmp_path / "keep.py").write_text("a = 1\nb = 2\nc = 3\n")
    (tmp_path / "gone.py").write_text("x = 1\n")
    (tmp_path / "moved.py").write_text("\n".join(f"l{i} = {i}" for i in range(20)) + "\n")
    _git(tmp_path, "add", "-A")
    _git(tmp_path, "commit", "-qm", "base")
    base = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=tmp_path, text=True).strip()

    (tmp_path / "keep.py").write_text("a = 1\nb = 99\nc = 3\n")
    (tmp_path / "added.py").write_text("n = 1\nm = 2\n")
    (tmp_path / "gone.py").unlink()
    _git(tmp_path, "mv", "moved.py", "renamed.py")
    _git(tmp_path, "add", "-A")
    _git(tmp_path, "commit", "-qm", "change")

    changed = get_changed_lines(base, "HEAD", str(tmp_path))
    assert changed == {"added.py": [(1, 2)], "keep.py": [(2, 2)]}


def test_bad_ref_raises_diff_error(tmp_path):
    _git(tmp_path, "init", "-q")
    with pytest.raises(DiffError):
        get_changed_lines("nope", "alsonope", str(tmp_path))


def test_option_injection_is_rejected(tmp_path):
    with pytest.raises(DiffError):
        get_changed_lines("--output=evil", "HEAD", str(tmp_path))
