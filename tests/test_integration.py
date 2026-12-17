"""Whole runs of the program, as a user or a pipeline would start it."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

ROOT = Path(__file__).parent.parent
SAMPLES = Path(__file__).parent / "compiled"


def run(*args: str, cwd: Path) -> subprocess.CompletedProcess[str]:
    env = {**os.environ, "PYTHONPATH": str(ROOT / "src"), "PYTHONIOENCODING": "utf-8"}
    return subprocess.run(
        [sys.executable, "-m", "pqsift", *args],
        cwd=cwd, env=env, capture_output=True, text=True, encoding="utf-8", timeout=120,
    )  # fmt: skip


@pytest.fixture
def project(tmp_path) -> Path:
    """A small service with one problem in every kind of file that is read."""
    root = tmp_path / "shop"
    files = {
        "app/token.py": 'import hashlib\nhashlib.new("".join(["m", "d", "5"]))\n',
        "app/own.py": "def ksa(k):\n    j = (j + S[i] + k[i % len(k)]) % 256\n",
        "web/sign.js": 'const {createSign: s} = require("crypto");\ns("RSA-SHA1");\n',
        "src/Pay.java": 'Cipher.getInstance("DES/ECB/PKCS5Padding");\n',
        "deploy/nginx.conf": "ssl_protocols TLSv1 TLSv1.2;\n",
        "requirements.txt": "pycrypto==2.6.1\n",
        "logs/debug.py": "import hashlib\nhashlib.md5()\n",
        ".gitignore": "logs/\n",
    }
    for name, text in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text, encoding="utf-8")
    (root / "bin").mkdir()
    shutil.copy(SAMPLES / "openssl_calls.elf", root / "bin" / "gateway")
    return root


def cbom_files(path: Path) -> dict[str, set[str]]:
    found: dict[str, set[str]] = {}
    for component in json.loads(path.read_text("utf-8"))["components"]:
        for place in component["evidence"]["occurrences"]:
            found.setdefault(place["location"], set()).add(component["name"])
    return found


def test_short_form_scans_every_kind_of_file(project):
    result = run(".", "--format", "all", cwd=project)
    assert result.returncode == 0, result.stderr
    report = project / "pqsift-report"
    assert {p.name for p in report.iterdir()} == {
        "cbom.json", "report.html", "findings.sarif", "summary.md",
    }  # fmt: skip
    found = cbom_files(report / "cbom.json")
    assert set(found) == {
        "app/token.py", "app/own.py", "web/sign.js", "src/Pay.java", "deploy/nginx.conf",
        "requirements.txt", "bin/gateway",
    }  # fmt: skip
    assert "detector error" not in result.stdout + result.stderr


def test_two_runs_write_the_same_bytes(project):
    for name in ("one", "two"):
        assert (
            run("scan", ".", "--format", "all", "--out", f"../{name}", cwd=project).returncode == 0
        )
    for file in ("findings.sarif", "summary.md"):
        assert (project.parent / "one" / file).read_bytes() == (
            project.parent / "two" / file
        ).read_bytes()
    one, two = (
        json.loads((project.parent / n / "cbom.json").read_text("utf-8")) for n in ("one", "two")
    )
    for document in (one, two):
        document["metadata"].pop("timestamp")
        document.pop("serialNumber", None)
    assert one == two


def test_gates_and_exit_codes(project):
    assert run("--fail-on", "P0", ".", "--quiet", cwd=project).returncode == 1
    assert run("app/own.py", "--fail-on", "P0", "--out", "r", cwd=project).returncode in (0, 1)
    assert run("no-such-command", cwd=project).returncode == 2
    assert run("scan", "missing", cwd=project).returncode == 2
    assert run("--version", cwd=project).stdout.startswith("pqsift ")
    assert run(cwd=project).returncode == 0  # help


def test_a_folder_named_like_a_command_needs_the_long_form(project):
    (project / "plan").mkdir()
    (project / "plan" / "a.py").write_text("import hashlib\nhashlib.md5()\n", encoding="utf-8")
    assert "# " in run("plan", cwd=project).stdout  # the command wins
    assert "1 findings" in run("scan", "plan", "--out", "r", cwd=project).stdout


def test_baseline_diff_and_trend(project):
    run(".", "--format", "cbom", "--out", "base", cwd=project)
    (project / "app" / "new.py").write_text("import hashlib\nhashlib.sha1()\n", encoding="utf-8")
    run(".", "--format", "cbom", "--out", "now", "--exclude", "base", cwd=project)
    base, now = "base/cbom.json", "now/cbom.json"
    assert run("diff", base, base, "--fail-on-new", "P3", cwd=project).returncode == 0
    changed = run("diff", base, now, "--fail-on-new", "P0", cwd=project)
    assert changed.returncode == 1 and "app/new.py" in changed.stdout
    assert len(run("trend", base, now, cwd=project).stdout.splitlines()) == 3
    assert run("plan", ".", cwd=project).stdout.startswith("#")


def test_files_from_before_the_rename_still_work(project):
    """The project was called Lattice up to its first release."""
    (project / "lattice.toml").write_text(
        '[[accept]]\nalgorithm = "MD5"\npath = "app/**"\nreason = "cache key"\n', encoding="utf-8"
    )
    run(".", "--format", "cbom", "--out", "base", cwd=project)
    text = (project / "base" / "cbom.json").read_text("utf-8")
    assert '"pqsift:acceptedReason"' in text
    (project / "old.json").write_text(text.replace('"pqsift:', '"lattice:'), encoding="utf-8")
    same = run("diff", "old.json", "base/cbom.json", "--fail-on-new", "P3", cwd=project)
    assert same.returncode == 0, same.stdout
    assert len(run("trend", "old.json", cwd=project).stdout.splitlines()) == 2
    (project / "pqsift.toml").write_text("", encoding="utf-8")  # the new name wins
    run(".", "--format", "cbom", "--out", "base", cwd=project)
    assert '"pqsift:acceptedReason"' not in (project / "base" / "cbom.json").read_text("utf-8")


def test_names_and_versions_agree_everywhere():
    meta = tomllib.loads((ROOT / "pyproject.toml").read_text("utf-8"))["project"]
    import pqsift

    assert meta["name"] == "pqsift" and meta["scripts"] == {"pqsift": "pqsift.cli:main"}
    assert meta["version"] == pqsift.__version__ and meta["dependencies"] == []
    assert f"version: {meta['version']}" in (ROOT / "CITATION.cff").read_text("utf-8")
    server = json.loads((ROOT / "server.json").read_text("utf-8"))
    assert {server["version"], server["packages"][0]["version"]} == {meta["version"]}
    # the MCP registry looks for this line in the README on PyPI
    assert f"<!-- mcp-name: {server['name']} -->" in (ROOT / "README.md").read_text("utf-8")
    # the release workflow refuses to publish without its text
    assert (ROOT / ".github" / "releases" / f"v{meta['version']}.md").stat().st_size > 0


@pytest.mark.skipif(os.name == "nt" or not shutil.which("git"), reason="needs bash and git")
def test_github_action_gates_only_on_what_a_pull_request_adds(project, tmp_path):
    (tmp_path / "bin").mkdir()
    tool = tmp_path / "bin" / "pqsift"
    tool.write_text(f'#!/bin/sh\nexec "{sys.executable}" -m pqsift "$@"\n', encoding="utf-8")
    tool.chmod(0o755)

    def git(*args: str) -> str:
        identity = ["-c", "user.name=t", "-c", "user.email=t@example.com"]
        done = subprocess.run(
            ["git", *identity, *args], cwd=project, capture_output=True, text=True, check=True
        )
        return done.stdout.strip()

    def action(base: str) -> str:
        output = tmp_path / "output"
        output.write_text("", encoding="utf-8")
        env = {
            **os.environ, "PATH": f"{tmp_path / 'bin'}:{os.environ['PATH']}",
            "PYTHONPATH": str(ROOT / "src"), "PQSIFT_FAIL_ON": "P0", "PQSIFT_BASE_SHA": base,
            "GITHUB_OUTPUT": str(output), "GITHUB_STEP_SUMMARY": str(tmp_path / "summary"),
        }  # fmt: skip
        subprocess.run(
            ["bash", str(ROOT / "scripts" / "github_action.sh")], cwd=project, env=env, check=True
        )
        return output.read_text("utf-8")

    git("init", "-q")
    git("add", ".")
    git("commit", "-qm", "one")
    base = git("rev-parse", "HEAD")
    assert "exit-code=0" in action(base)
    (project / "app" / "new.py").write_text("import hashlib\nhashlib.sha1()\n", encoding="utf-8")
    git("add", ".")
    git("commit", "-qm", "two")
    assert "exit-code=1" in action(base)
    assert "exit-code=1" in action("")  # not a pull request: everything counts
