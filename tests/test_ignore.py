"""``.gitignore`` rules, checked against git itself where git is available."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from pqsift.core.ignore import IgnoreRules
from pqsift.core.walker import Walker


def ignored(tmp_path: Path, patterns: str, path: str) -> bool:
    (tmp_path / ".gitignore").write_text(patterns, encoding="utf-8")
    return IgnoreRules(tmp_path).ignored(tmp_path / path.rstrip("/"), path.endswith("/"))


CASES = [
    ("*.log", "a.log", True),
    ("*.log", "x/y/a.log", True),
    ("/a.log", "a.log", True),
    ("/a.log", "x/a.log", False),
    ("x/a.log", "x/a.log", True),
    ("x/a.log", "y/x/a.log", False),
    ("build/", "build", False),
    ("build/", "build/", True),
    ("**/gen", "a/b/gen", True),
    ("a/**/z", "a/z", True),
    ("a/**/z", "a/b/c/z", True),
    ("a/**", "a/b", True),
    ("*.log\n!keep.log", "keep.log", False),
    ("*.log\n!keep.log\nkeep.log", "keep.log", True),
    ("f[0-9].c", "f7.c", True),
    ("f[!0-9].c", "f7.c", False),
    ("f?.c", "f/.c", False),
    ("# note", "# note", False),
    ("\\#a", "#a", True),
    ("\\!a", "!a", True),
    ("a b ", "a b", True),
    ("a*c", "a/c", False),
    ("", "a", False),
]


@pytest.mark.parametrize("patterns,path,expected", CASES)
def test_rules(tmp_path, patterns, path, expected):
    assert ignored(tmp_path, patterns, path) is expected


@pytest.mark.skipif(shutil.which("git") is None, reason="needs git")
def test_rules_agree_with_git(tmp_path):
    for number, (patterns, path, expected) in enumerate(CASES):
        root = tmp_path / str(number)
        root.mkdir()
        subprocess.run(["git", "init", "-q", str(root)], check=True)
        (root / ".gitignore").write_text(patterns + "\n", encoding="utf-8")
        if path.endswith("/"):
            (root / path).mkdir(parents=True)
        result = subprocess.run(["git", "-C", str(root), "check-ignore", "-q", "--no-index", path])
        assert (result.returncode == 0) is expected, (patterns, path)


def test_nested_files_override_the_ones_above(tmp_path):
    (tmp_path / ".git").mkdir()
    (tmp_path / ".gitignore").write_text("*.txt\n/app/secret/\n", encoding="utf-8")
    (tmp_path / "app" / "secret").mkdir(parents=True)
    (tmp_path / "app" / ".gitignore").write_text("!b.txt\n", encoding="utf-8")
    for name in ("a.txt", "app/a.txt", "app/b.txt", "app/secret/c.py", "app/d.py"):
        (tmp_path / name).write_text("x", encoding="utf-8")
    names = {p.relative_to(tmp_path).as_posix() for p, _ in Walker(tmp_path).walk()}
    assert names == {".gitignore", "app/.gitignore", "app/b.txt", "app/d.py"}
    below = {p.name for p, _ in Walker(tmp_path / "app").walk()}  # rules of the parent still apply
    assert below == {".gitignore", "b.txt", "d.py"}


def test_hostile_patterns_are_dropped(tmp_path):
    assert not ignored(tmp_path, "*a" * 40, "a" * 200)
    assert not ignored(tmp_path, "[", "x")
    assert not ignored(tmp_path, "[z-a]", "x")
