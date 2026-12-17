"""File discovery: recursion, excludes, .gitignore, binary and size guards.

The walker is the only component that touches the filesystem. It yields
``(path, content)`` pairs; binary files are yielded with ``content=None`` and
their bytes held in ``raw`` for detectors that read compiled code or keystores.

``.gitignore`` files are honoured in full (``core.ignore``), including those
of the repository the scan root sits in.
"""

from __future__ import annotations

import base64
import fnmatch
import logging
import os
import stat
from collections import deque
from collections.abc import Iterator
from concurrent.futures import Future, ThreadPoolExecutor
from pathlib import Path
from typing import NamedTuple

from pqsift.core.der import looks_like_certificate
from pqsift.core.ignore import IgnoreRules
from pqsift.core.models import ScanStats

logger = logging.getLogger(__name__)

#: vendored/build trees that are never the scan target's own code
DEFAULT_EXCLUDED_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".tox",
        ".venv",
        "venv",
        ".mypy_cache",
        ".ruff_cache",
        ".pytest_cache",
        "__pycache__",
        "node_modules",
        "vendor",
        "third_party",
        "target",
        "dist",
        "build",
        "site-packages",
        ".eggs",
    }
)

#: the subset of the above that holds what a project ships rather than what it
#: borrows; scanned unless .gitignore or ``--skip-build-output`` says otherwise
BUILD_OUTPUT_DIRS = frozenset({"target", "dist", "build"})

DEFAULT_MAX_FILE_BYTES = 1_000_000
#: compiled programs are larger than source and cheaper per byte to read
MAX_BINARY_BYTES = 64_000_000

_PROGRAM_MAGIC = (
    b"\x7fELF",
    b"MZ",
    b"PK\x03\x04",
    b"\xca\xfe\xba\xbe",
    b"!<arch>\n",
    b"\xcf\xfa\xed\xfe",
    b"\xce\xfa\xed\xfe",
    b"\x00asm",
)


#: threads that open files, and how many files they may be ahead
_READERS = 8
_READ_AHEAD = 32
#: files above this size are read one at a time
_LARGE = 2_000_000
#: characters kept between the two passes of a scan
_REMEMBER_LIMIT = 150_000_000


class _Loaded(NamedTuple):
    """What reading one file gave: text, or bytes of a binary, or a reason to skip it."""

    text: str | None = None
    raw: bytes = b""
    problem: str = ""
    large: bool = False


class Walker:
    """Walks a directory tree (or single file) applying all skip rules."""

    def __init__(
        self,
        root: Path,
        exclude: tuple[str, ...] = (),
        max_bytes: int = DEFAULT_MAX_FILE_BYTES,
        respect_gitignore: bool = True,
        include_build_output: bool = True,
    ) -> None:
        self.root = root
        self.exclude = tuple(exclude)
        self.max_bytes = max_bytes
        self.stats = ScanStats()
        self._excluded_dirs = DEFAULT_EXCLUDED_DIRS - (
            BUILD_OUTPUT_DIRS if include_build_output else frozenset()
        )
        self._ignore = IgnoreRules(root) if respect_gitignore and root.is_dir() else None
        #: bytes of the binary file yielded last
        self.raw = b""
        self._known: dict[Path, _Loaded] = {}
        self._remembered: dict[Path, _Loaded] = {}
        self._remembered_size = 0

    def walk(self, remember: bool = False) -> Iterator[tuple[Path, str | None]]:
        """Yield (path, text content) pairs; content is None for binary files.

        Files are opened by a few threads, because virus scanners make opening
        a file slow on many machines. The order stays that of the folder tree.
        ``remember`` keeps text for a later walk by the walker that ``adopt``s it.
        """
        waiting: deque[tuple[Path, Future[_Loaded] | _Loaded]] = deque()
        with ThreadPoolExecutor(max_workers=_READERS) as pool:
            for path in self._paths():
                known = self._known.pop(path, None)
                waiting.append((path, known or pool.submit(self._load, path)))
                if len(waiting) >= _READ_AHEAD:
                    yield from self._deliver(*waiting.popleft(), remember)
            while waiting:
                yield from self._deliver(*waiting.popleft(), remember)

    def adopt(self, earlier: Walker) -> None:
        """Reuse what an earlier walk over the same files remembered."""
        self._known = earlier._remembered

    def _paths(self) -> Iterator[Path]:
        if self.root.is_file():
            yield self.root
            return
        for dirpath, dirnames, filenames in os.walk(self.root, followlinks=False):
            dirnames[:] = sorted(
                d
                for d in dirnames
                if d not in self._excluded_dirs
                and not self._excluded(Path(dirpath, d), is_dir=True)
            )
            for filename in sorted(filenames):
                path = Path(dirpath, filename)
                if self._excluded(path, is_dir=False):
                    self._skip(path, "excluded")
                else:
                    yield path

    def _deliver(
        self, path: Path, pending: Future[_Loaded] | _Loaded, remember: bool
    ) -> Iterator[tuple[Path, str | None]]:
        loaded = pending.result() if isinstance(pending, Future) else pending
        if loaded.large:
            loaded = self._load(path, read_large=True)
        if loaded.problem:
            self._skip(path, loaded.problem)
            return
        if remember and loaded.text is not None:
            self._remembered_size += len(loaded.text)
            if self._remembered_size <= _REMEMBER_LIMIT:
                self._remembered[path] = loaded
        self.raw = loaded.raw
        yield path, loaded.text

    # -- skip rules -----------------------------------------------------------

    def _excluded(self, path: Path, is_dir: bool) -> bool:
        if self.exclude:
            rel = path.relative_to(self.root).as_posix()
            candidates = (rel, path.name, rel + "/" if is_dir else rel)
            for pattern in self.exclude:
                if any(fnmatch.fnmatch(c, pattern) for c in candidates):
                    return True
        return self._ignore is not None and self._ignore.ignored(path, is_dir)

    def _skip(self, path: Path, reason: str) -> None:
        self.stats.files_skipped += 1
        logger.debug("skipping %s: %s", path, reason)
        if reason == "excluded":
            return  # asked for, so not worth a warning
        if len(self.stats.skipped_reasons) < 200:  # keep the report bounded
            shown = path.relative_to(self.root) if path != self.root else path
            self.stats.skipped_reasons.append(f"{shown.as_posix()}: {reason}")

    # -- loading ----------------------------------------------------------------

    def _load(self, path: Path, read_large: bool = False) -> _Loaded:
        """Read a file defensively; runs in a reader thread and changes no state.

        Symlinked files are skipped outright: a hostile repository could
        plant a symlink pointing outside the scan root (an SSH key, another
        tenant's files) and the victim's scan would read it and quote
        redacted fragments into a report. Not following file symlinks closes
        that hole; directory symlinks are already excluded by
        ``os.walk(followlinks=False)``. Anything that is not a regular file is
        skipped too: opening a named pipe would wait forever.
        """
        try:
            info = path.lstat()
            if stat.S_ISLNK(info.st_mode):
                return _Loaded(problem="symlink (not followed: may point outside the scan root)")
            if not stat.S_ISREG(info.st_mode):
                return _Loaded(problem="not a regular file")
            size = info.st_size
            if size > self.max_bytes and not self._is_program(path, size):
                return _Loaded(problem=f"exceeds size cap ({size} bytes)")
            if size > _LARGE and not read_large:
                return _Loaded(large=True)  # read one at a time, to bound memory
            with path.open("rb") as file:
                raw = file.read(max(self.max_bytes, size) + 1)
        except OSError as exc:
            return _Loaded(problem=f"unreadable ({exc.__class__.__name__})")
        if path.suffix.lower() in _CERTIFICATE_EXTENSIONS and looks_like_certificate(raw):
            return _Loaded(text=_as_pem(raw))  # public, so it can be read like its PEM form
        if b"\x00" in raw[:4096]:
            return _Loaded(raw=raw)
        return _Loaded(text=raw.decode("utf-8", errors="replace"))

    @staticmethod
    def _is_program(path: Path, size: int) -> bool:
        """Whether an oversized file is compiled code, which has its own limit."""
        if size > MAX_BINARY_BYTES:
            return False
        with path.open("rb") as file:
            return file.read(8).startswith(_PROGRAM_MAGIC)


_CERTIFICATE_EXTENSIONS = frozenset({".der", ".cer", ".crt"})


def _as_pem(der: bytes) -> str:
    body = base64.b64encode(der).decode("ascii")
    return f"-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----\n"
