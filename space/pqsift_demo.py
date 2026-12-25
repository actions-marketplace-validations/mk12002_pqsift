"""The Python side of the browser demo: source code or configuration in, pqsift's own HTML report out.

``worker.js`` runs this inside Pyodide, using the released package from PyPI.
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
from concurrent.futures import Future
from pathlib import Path
from typing import Any

from pqsift.core import walker
from pqsift.core.engine import scan
from pqsift.detectors.registry import all_detectors
from pqsift.emitters import html_emitter

MAX_INPUT_BYTES = 2_000_000


def _message(text: str) -> str:
    return json.dumps({"message": text})


class InlineExecutor:
    """Stands in for ThreadPoolExecutor: Python in a browser cannot start threads."""

    def __init__(self, max_workers: int | None = None) -> None:
        pass

    def __enter__(self) -> InlineExecutor:
        return self

    def __exit__(self, *exc: object) -> None:
        pass

    def submit(self, function: Any, *args: Any) -> Future[Any]:
        future: Future[Any] = Future()
        try:
            future.set_result(function(*args))
        except Exception as error:  # noqa: BLE001 - the caller gets it from result()
            future.set_exception(error)
        return future


if sys.platform == "emscripten":
    walker.ThreadPoolExecutor = InlineExecutor  # type: ignore[misc, assignment]


def scan_text(text: str, kind: str = "app.py") -> str:
    """Scan ``text`` as a file called ``kind``. Return JSON with ``html`` or a ``message``."""
    if not text.strip():
        return _message("Paste some code first, or load an example.")
    data = text.encode("utf-8", "replace")
    if len(data) > MAX_INPUT_BYTES:
        return _message("That is over 2 MB. Run pqsift locally for input this large.")

    previous = Path.cwd()
    with tempfile.TemporaryDirectory() as temporary:
        folder = Path(temporary).resolve() / "pasted"
        folder.mkdir()
        (folder / (Path(kind).name or "app.py")).write_bytes(data)
        os.chdir(folder)
        try:
            cbom = scan(Path(), all_detectors())
        finally:
            os.chdir(previous)
    return json.dumps({"html": html_emitter.emit(cbom)})
