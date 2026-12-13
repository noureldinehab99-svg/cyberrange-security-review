import json
import subprocess

from security_agent.cli import main


def _git(repo, *args):
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *args],
                   cwd=repo, check=True, capture_output=True, text=True)


def test_cli_writes_intermediate_json_and_reports_unscanned(tmp_path, monkeypatch):
    import security_agent.scanners.bandit_scanner as bandit_mod
    monkeypatch.setattr(bandit_mod, "tool_command", lambda *a: None)  # simulate Bandit missing

    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    (repo / "a.py").write_text("x = 1\n")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "base")
    base = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()
    (repo / "a.py").write_text("x = 1\ny = 2\n")
    _git(repo, "commit", "-qam", "change")

    out = tmp_path / "reports"
    assert main(["--base", base, "--head", "HEAD", "--out", str(out), "--repo", str(repo)]) == 0

    data = json.loads((out / "intermediate.json").read_text(encoding="utf-8"))
    assert data["findings"] == []
    statuses = {s["name"]: s["status"] for s in data["scanner_statuses"]}
    assert statuses["bandit"] == "unavailable"
    tools = {n["tool"] for n in data["not_scanned"]}
    assert tools == {"bandit", "pip-audit"}  # bandit missing, requirements.txt unchanged
    assert [p.name for p in out.iterdir()] == ["intermediate.json"]  # writes only its report


def test_cli_returns_2_on_bad_ref(tmp_path):
    repo = tmp_path / "r"
    repo.mkdir()
    _git(repo, "init", "-q")
    assert main(["--base", "nope", "--head", "nope", "--out", str(tmp_path / "o"), "--repo", str(repo)]) == 2
