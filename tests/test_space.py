"""The browser demo in ``space/`` must match this version and its own examples."""

from __future__ import annotations

import importlib.util
import json
import re
from pathlib import Path

import pytest

from pqsift import __version__

SPACE = Path(__file__).resolve().parent.parent / "space"


@pytest.fixture(scope="module")
def demo():
    spec = importlib.util.spec_from_file_location("pqsift_demo", SPACE / "pqsift_demo.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _example(name: str) -> str:
    return (SPACE / name).read_text(encoding="utf-8")


def _scan(demo, text: str, kind: str) -> dict[str, str]:
    return json.loads(demo.scan_text(text, kind))


def test_worker_installs_this_version():
    pinned = re.search(r'PQSIFT = "([^"]+)"', _example("worker.js"))
    assert pinned and pinned[1] == __version__


def test_page_names_existing_examples():
    names = re.findall(r'data-example="([^"]+)"', _example("index.html"))
    assert len(names) == 2 and all((SPACE / name).is_file() for name in names)


@pytest.mark.parametrize("text", ["", "  \n"])
def test_empty_input_gets_a_message(demo, text):
    assert set(_scan(demo, text, "")) == {"message"}


def test_oversized_input_is_refused(demo):
    assert "2 MB" in _scan(demo, "#" * (demo.MAX_INPUT_BYTES + 1), "")["message"]


def test_legacy_example_is_flagged(demo):
    html = _scan(demo, _example("example-legacy.py"), "app.py")["html"]
    assert "RSA" in html and "MD5" in html


def test_modern_example_needs_no_change(demo):
    html = _scan(demo, _example("example-modern.py"), "app.py")["html"]
    assert "P0" not in re.sub(r"<style.*?</style>", "", html, flags=re.S).split("Executive")[0]
    assert "100 /100" in re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", html))


def test_the_stand_in_for_threads_gives_the_same_report(demo, monkeypatch):
    """Browsers cannot start threads, so the page swaps the file reader's thread pool."""
    text = _example("example-legacy.py")
    normal = _scan(demo, text, "app.py")["html"]
    monkeypatch.setattr(demo.walker, "ThreadPoolExecutor", demo.InlineExecutor)
    inline = _scan(demo, text, "app.py")["html"]
    without_time = re.compile(r"\d{4}-\d\d-\d\dT[\d:+.]+")
    assert without_time.sub("", inline) == without_time.sub("", normal)


def test_the_report_needs_no_scripts_and_escapes_input(demo):
    """The page shows it in a sandboxed frame, so it must work without JavaScript."""
    text = "import hashlib\nhashlib.md5(b'<script>alert(1)</script>')\n"
    assert "<script" not in _scan(demo, text, "app.py")["html"].lower()


def test_a_path_in_the_file_name_cannot_leave_the_folder(demo, tmp_path):
    outside = tmp_path / "app.py"
    _scan(demo, "x = 1\n", str(outside))
    assert not outside.exists()
