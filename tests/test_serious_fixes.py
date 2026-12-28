"""One test, or a few, for each serious problem found in the December 2026 review."""

import hashlib
import hmac
import json
import subprocess
from pathlib import Path

import pytest
from click.testing import CliRunner

from pysec import cli, deps, scanner, secrets
from pysec.cli import main

ROOT = Path(__file__).resolve().parent.parent

# Built in pieces so that secret scanners do not flag this file.
SAMPLES = {
    "aws id": 'ID = "' + "AKIA" + 'QWERTYUIOPASDFGH"',
    "aws secret": 'aws_secret_access' + '_key = "' + "abcdEFGH/1234+" * 3 + '"',
    "github": 'x = "' + "ghp_" + "aB3" * 12 + '"',
    "api key": "api" + '_key = "' + "a1B2c3D4" * 3 + '"',
    "quoted": "pass" + 'word = "correct-horse"',
    "json": '{"pass' + 'word": "correct-horse"}',
    "private key": "-----BEGIN " + "PRIVATE KEY-----",
    "rsa key": "-----BEGIN RSA " + "PRIVATE KEY-----",
}


def run(*args):
    return CliRunner().invoke(main, [str(a) for a in args])


# 1. Secret scanning

@pytest.mark.parametrize("name", SAMPLES)
def test_secret_is_found_and_never_repeated(tmp_path, name):
    (tmp_path / "app.py").write_text(SAMPLES[name])
    results = secrets.scan_secrets(tmp_path)
    assert [r["type"] for r in results] == ["secret_leak"]
    report = json.dumps(results)
    for value in ("QWERTYUIOP", "abcdEFGH", "aB3aB3", "a1B2c3", "correct-horse"):
        assert value not in report


def test_failed_scanner_is_reported_and_survives_the_severity_filter(tmp_path, monkeypatch):
    def broken(*args, **kwargs):
        raise RuntimeError("boom")
    monkeypatch.setattr(scanner, "scan_secrets", broken)
    out = tmp_path / "out.json"
    run("scan", tmp_path, "--severity", "critical", "--format", "json", "-o", out)
    assert [i["type"] for i in json.loads(out.read_text())["issues"]] == ["scan_error"]


def test_unparseable_file_is_reported(tmp_path):
    (tmp_path / "bad.py").write_text("def (:\n")
    assert "scan_error" in [r["type"] for r in scanner.Scanner(tmp_path).scan()]


def test_folder_named_like_a_source_file_is_not_an_error(tmp_path):
    for name in ("socket.py", "chart.js", "main.tf", "app.json"):
        (tmp_path / name).mkdir()
    results = scanner.Scanner(tmp_path, full_scan=True).scan()
    assert "scan_error" not in [r["type"] for r in results]


# 2. --fix

def test_fix_is_refused_and_changes_nothing(tmp_path):
    source = 'import os\nos.system("x")\nprint(f"hi {os.name}")\n'
    (tmp_path / "app.py").write_text(source)
    result = run("scan", tmp_path, "--fix")
    assert result.exit_code == 2 and "switched off" in result.output
    assert run("scan", tmp_path, "--fix", "--dry-run").exit_code == 0
    assert (tmp_path / "app.py").read_text() == source


# 3. CI

def test_ci_does_not_install_the_unrelated_pypi_package():
    files = [*ROOT.glob(".github/workflows/*.yml"), ROOT / "Jenkinsfile", ROOT / ".gitlab-ci/gitlab-ci.yml"]
    assert len(files) >= 4
    for file in files:
        assert "pip install pysec" not in file.read_text(encoding="utf-8")


# 4. Vulnerability checks

def fake_audit(monkeypatch, found=None):
    calls = []

    def audit(pins):
        calls.append(pins)
        return [
            {"name": n, "version": v, "vulns": [{"id": "PYSEC-1", "aliases": ["CVE-1"], "fix_versions": ["9"],
                                                 "description": "bad"}] if (n, v) == found else []}
            for n, v in pins
        ]
    monkeypatch.setattr(deps, "_run_pip_audit", audit)
    return calls


def test_only_the_affected_version_is_flagged(tmp_path, monkeypatch):
    fake_audit(monkeypatch, found=("django", "1.8"))
    (tmp_path / "requirements.txt").write_text("Django==1.8\nflask-login==0.6\nurllib3>=2\n")
    results = {r["location"]: r["type"] for r in deps.scan_dependencies(tmp_path)}
    assert results == {"requirements.txt:1": "vulnerable_dependency", "requirements.txt:3": "unchecked_dependency"}


def test_all_dependency_files_are_read_without_running_them(tmp_path):
    (tmp_path / "requirements.txt").write_text("-r more.txt\n-r ../outside.txt\na==1 \\\n  --hash=sha256:00\n")
    (tmp_path / "more.txt").write_text("b[x]==2 ; python_version > '3'  # note\n-r requirements.txt\n")
    (tmp_path / "pyproject.toml").write_text('[project]\ndependencies = ["c[y]==3", "d"]\n')
    (tmp_path / "setup.py").write_text("raise SystemExit\nsetup(install_requires=['e==5'])\n")
    pins, unchecked = deps.read_dependencies(tmp_path)
    assert [p[:2] for p in pins] == [("b", "2"), ("a", "1"), ("c", "3"), ("e", "5")]
    assert [u["location"] for u in unchecked] == ["requirements.txt:2", "pyproject.toml"]


def test_two_versions_of_one_package_are_both_checked(monkeypatch):
    calls = fake_audit(monkeypatch)
    deps.audit_packages([("a", "1"), ("a", "2")])
    assert calls == [[("a", "1")], [("a", "2")]]


def test_failed_audit_is_never_a_clean_result(tmp_path, monkeypatch):
    monkeypatch.setattr(deps.subprocess, "run",
                        lambda *a, **k: subprocess.CompletedProcess(a, 1, "", "no network"))
    (tmp_path / "requirements.txt").write_text("a==1\n")
    for command in (["check", "a==1"], ["cve", tmp_path]):
        result = run(*command)
        assert result.exit_code == 1 and "no network" in result.output
    results = scanner.Scanner(tmp_path, check_dependencies=True).scan()
    assert "scan_error" in [r["type"] for r in results]


def test_one_cve_listed_twice_is_reported_once(monkeypatch):
    vuln = {"aliases": ["CVE-1"], "fix_versions": ["2"], "description": "bad"}
    monkeypatch.setattr(deps, "_run_pip_audit", lambda pins: [
        {"name": "a", "version": "1", "vulns": [{**vuln, "id": "PYSEC-1"}, {**vuln, "id": "GHSA-1"}]}])
    found, _ = deps.audit_packages([("a", "1")])
    assert [v["id"] for v in found] == ["CVE-1"]


def test_check_needs_an_exact_version():
    assert run("check", "django").exit_code == 2


# 5. Security holes

def test_folder_name_is_not_run_as_a_command(tmp_path, monkeypatch):
    folder = tmp_path / "a$(touch PWNED)"
    folder.mkdir()
    (folder / "app.py").write_text("eval(x)\n")
    calls = []

    def record(cmd, **kwargs):
        calls.append((cmd, kwargs))
        return subprocess.CompletedProcess(cmd, 0, "", "")
    monkeypatch.setattr(cli.subprocess, "run", record)
    assert run("scan", folder, "--opencode").exit_code == 0
    (cmd, kwargs), = calls
    assert cmd[1] == "run" and not kwargs.get("shell")
    assert "PWNED" not in " ".join(cmd)


@pytest.fixture
def webhook(tmp_path, monkeypatch):
    from pysec import webhook as module
    monkeypatch.setattr(module, "RESULTS_DIR", tmp_path / "results")
    monkeypatch.setenv("WEBHOOK_SECRET", "s3cret")
    client = module.app.test_client()

    def send(body, key="s3cret"):
        data = json.dumps(body).encode()
        signature = "sha256=" + hmac.new((key or "").encode(), data, hashlib.sha256).hexdigest()
        return client.post("/webhook", data=data, content_type="application/json",
                           headers={"X-Signature": signature} if key else {})
    return send


BODY = {"event": "scan_completed", "repository": "org/name", "branch": "main", "results": {}}


def test_webhook_needs_a_secret_and_a_valid_signature(webhook, monkeypatch):
    assert webhook(BODY).status_code == 200
    assert webhook(BODY, key=None).status_code == 401
    assert webhook(BODY, key="wrong").status_code == 401
    assert webhook(["not an object"]).status_code == 400
    monkeypatch.delenv("WEBHOOK_SECRET")
    assert webhook(BODY).status_code == 503


@pytest.mark.parametrize("name", ["../escaped", "/tmp/abs", "..\\escaped", "C:\\x", "..", "org/name"])
def test_webhook_files_stay_in_the_results_folder(webhook, tmp_path, name):
    assert webhook({**BODY, "repository": name, "branch": name}).status_code == 200
    assert len(list((tmp_path / "results").iterdir())) == 1
    assert [p.name for p in tmp_path.iterdir()] == ["results"]
