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
from collections.abc import Iterator
from pathlib import Path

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

    def walk(self) -> Iterator[tuple[Path, str | None]]:
        """Yield (path, text content) pairs; content is None for binary files."""
        if self.root.is_file():
            item = self._load(self.root)
            if item is not None:
                yield self.root, (None if item == _BINARY else item)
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
                    continue
                content = self._load(path)
                if content is not None:
                    yield path, (None if content == _BINARY else content)

    # -- skip rules -----------------------------------------------------------

    def _excluded(self, path: Path, is_dir: bool) -> bool:
        rel = path.relative_to(self.root).as_posix()
        candidates = (rel, path.name, rel + "/" if is_dir else rel)
        for pattern in self.exclude:
            if any(fnmatch.fnmatch(c, pattern) for c in candidates):
                return True
        return self._ignore is not None and self._ignore.ignored(path, is_dir)

    def _skip(self, path: Path, reason: str) -> None:
        self.stats.files_skipped += 1
        logger.debug("skipping %s: %s", path, reason)
        if len(self.stats.skipped_reasons) < 200:  # keep the report bounded
            self.stats.skipped_reasons.append(f"{path}: {reason}")

    # -- loading ----------------------------------------------------------------

    def _load(self, path: Path) -> str | None:
        """Read a file defensively. Returns text, the binary sentinel, or None.

        Symlinked files are skipped outright: a hostile repository could
        plant a symlink pointing outside the scan root (an SSH key, another
        tenant's files) and the victim's scan would read it and quote
        redacted fragments into a report. Not following file symlinks closes
        that hole; directory symlinks are already excluded by
        ``os.walk(followlinks=False)``.
        """
        try:
            if path.is_symlink():
                self._skip(path, "symlink (not followed: may point outside the scan root)")
                return None
            size = path.stat().st_size
            if size > self.max_bytes and not self._is_program(path, size):
                self._skip(path, f"exceeds size cap ({size} bytes)")
                return None
            raw = path.read_bytes()
        except OSError as exc:
            self._skip(path, f"unreadable ({exc.__class__.__name__})")
            return None
        if path.suffix.lower() in _CERTIFICATE_EXTENSIONS and looks_like_certificate(raw):
            return _as_pem(raw)  # public material, so it can be read like its PEM form
        if b"\x00" in raw[:4096]:
            self.raw = raw
            return _BINARY
        return raw.decode("utf-8", errors="replace")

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


#: sentinel: file exists and is within limits, but is binary
_BINARY = "\x00__pqsift_binary__"
