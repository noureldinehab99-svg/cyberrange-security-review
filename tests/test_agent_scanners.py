import json
import subprocess
from types import SimpleNamespace

import security_agent.scanners.bandit_scanner as bandit_mod
import security_agent.scanners.pip_audit_scanner as pip_mod
from security_agent.scanners import tool_command


def fake_runner(stdout="", stderr="", returncode=0, exc=None):
    def run(cmd, **kwargs):
        if exc:
            raise exc
        return SimpleNamespace(stdout=stdout, stderr=stderr, returncode=returncode)
    return run


def installed(monkeypatch, module):
    monkeypatch.setattr(module, "tool_command", lambda *a: ["tool"])


def test_bandit_not_installed_is_unavailable_not_exception(monkeypatch):
    monkeypatch.setattr(bandit_mod, "tool_command", lambda *a: None)
    status, results = bandit_mod.run_bandit(["app.py"])
    assert status.status == "unavailable" and results == []


def test_bandit_crash_is_failed_not_exception(monkeypatch):
    installed(monkeypatch, bandit_mod)
    status, results = bandit_mod.run_bandit(
        ["app.py"], runner=fake_runner(stdout="Traceback...", stderr="boom", returncode=2))
    assert status.status == "failed" and results == []


def test_bandit_cannot_start_is_failed(monkeypatch):
    installed(monkeypatch, bandit_mod)
    status, _ = bandit_mod.run_bandit(["app.py"], runner=fake_runner(exc=FileNotFoundError("no bandit")))
    assert status.status == "failed" and "could not start" in status.message


def test_bandit_timeout_is_failed(monkeypatch):
    installed(monkeypatch, bandit_mod)
    exc = subprocess.TimeoutExpired(cmd="bandit", timeout=1)
    status, _ = bandit_mod.run_bandit(["app.py"], timeout=1, runner=fake_runner(exc=exc))
    assert status.status == "failed" and "timed out" in status.message


def test_bandit_ok_with_findings_exit_code_1(monkeypatch):
    installed(monkeypatch, bandit_mod)
    payload = json.dumps({"results": [{"test_id": "B602"}], "errors": []})
    status, results = bandit_mod.run_bandit(["app.py"], runner=fake_runner(stdout=payload, returncode=1))
    assert status.status == "ok" and len(results) == 1


def test_bandit_partial_scan_is_reported_as_failed_but_keeps_results(monkeypatch):
    installed(monkeypatch, bandit_mod)
    payload = json.dumps({"results": [{"test_id": "B101"}], "errors": [{"filename": "bad.py", "reason": "syntax"}]})
    status, results = bandit_mod.run_bandit(["bad.py", "ok.py"], runner=fake_runner(stdout=payload))
    assert status.status == "failed" and "bad.py" in status.message and len(results) == 1


def test_bandit_no_files_does_not_run(monkeypatch):
    status, results = bandit_mod.run_bandit([], runner=fake_runner(exc=AssertionError("must not run")))
    assert status.status == "ok" and results == []


def test_pip_audit_not_installed(monkeypatch):
    monkeypatch.setattr(pip_mod, "tool_command", lambda *a: None)
    status, deps = pip_mod.run_pip_audit()
    assert status.status == "unavailable" and deps == []


def test_pip_audit_network_failure_is_failed(monkeypatch):
    installed(monkeypatch, pip_mod)
    status, deps = pip_mod.run_pip_audit(runner=fake_runner(stdout="", stderr="Connection error", returncode=1))
    assert status.status == "failed" and "Connection error" in status.message and deps == []


def test_pip_audit_parses_both_json_shapes(monkeypatch):
    installed(monkeypatch, pip_mod)
    dep = {"name": "flask", "version": "2.0.1", "vulns": []}
    for payload in (json.dumps({"dependencies": [dep]}), json.dumps([dep])):
        status, deps = pip_mod.run_pip_audit(runner=fake_runner(stdout=payload, returncode=1))
        assert status.status == "ok" and deps == [dep]


def test_tool_command_returns_none_for_unknown_tool():
    assert tool_command("definitely-not-a-real-tool-xyz", "definitely_not_a_module_xyz") is None
