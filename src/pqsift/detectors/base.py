"""Detector interface plus shared helpers (snippet redaction, regex fallback).

A detector turns file content into ``CryptoAsset`` instances. Detectors never
assess severity (that is ``core.severity``'s job) and never read files
themselves (the walker hands them content) — this keeps them trivially
testable and keeps I/O in one place.
"""

from __future__ import annotations

import bisect
import re
from abc import ABC, abstractmethod
from collections.abc import Iterable
from dataclasses import replace
from functools import lru_cache
from itertools import accumulate
from pathlib import PurePath

from pqsift.core.models import Confidence, CryptoAsset, Family
from pqsift.rules.names import Parsed, parse

#: Runs of >=24 base64/hex-ish characters are replaced before a snippet is
#: stored: they may be embedded keys, tokens, or other secret material.
_SECRET_RUN = re.compile(r"[A-Za-z0-9+/=_\-]{24,}")
_PEM_LINE = re.compile(r"-----(BEGIN|END)[^-]*-----")

_MAX_SNIPPET = 160


def redact(text: str) -> str:
    """Redact potential secret material from a snippet.

    Conservative by design: any long base64/hex-looking run is masked, and
    PEM body lines are dropped entirely. Losing a little context is always
    preferable to leaking a key byte into a report.
    """
    if _PEM_LINE.search(text):
        return "[PEM material redacted]"
    return _SECRET_RUN.sub(_mask, text)


def _mask(m: re.Match[str]) -> str:
    """Mask a long run unless it is, as a whole, an algorithm or suite name."""
    run = m.group()
    return run if parse(run) else "[redacted]"


def make_snippet(lines: list[str], line_number: int) -> str:
    """Return the redacted, truncated source line for a 1-based line number."""
    if not 1 <= line_number <= len(lines):
        return ""
    snippet = redact(lines[line_number - 1].strip())
    if len(snippet) > _MAX_SNIPPET:
        snippet = snippet[: _MAX_SNIPPET - 1] + "…"
    return snippet


#: no configuration or source line worth reading is longer than this
MAX_LINE = 4000
_LONG_GAP = re.compile(r"[ \t]{80,}")


def tame(content: str) -> str:
    """Bound the work a hostile file can cause, keeping line numbers intact.

    Regexes with two adjacent optional gaps go quadratic on huge whitespace
    runs, so long runs inside a line are shortened.
    """
    return _LONG_GAP.sub(" " * 80, content)


@lru_cache(maxsize=2)  # several detectors read the same file one after another
def _newlines(content: str) -> list[int]:
    lengths = accumulate(len(line) + 1 for line in content.split("\n"))
    return [end - 1 for end in lengths][:-1]


class LineIndex:
    """Map string offsets to 1-based line numbers in O(log n) per lookup.

    Regex detectors that match on the whole document and need each match's
    line would otherwise call ``content.count("\\n", 0, offset)`` per match —
    O(matches x length), quadratic on a hostile file crafted to contain many
    matches. Precomputing newline offsets once and binary-searching keeps a
    scan linear regardless of how adversarial the input is.
    """

    __slots__ = ("_newlines",)

    def __init__(self, content: str) -> None:
        self._newlines = _newlines(content)

    def line_of(self, offset: int) -> int:
        return bisect.bisect_right(self._newlines, offset - 1) + 1


_WEAK_DIGESTS = frozenset({"MD2", "MD4", "MD5", "SHA-1"})


def _differ(one: CryptoAsset, other: CryptoAsset) -> bool:
    """Whether both state a parameter and state it differently."""
    pairs = (
        (one.curve, other.curve),
        (one.key_size, other.key_size),
        (one.parameter_set, other.parameter_set),
        (one.digest, other.digest),
    )
    return any(a is not None and b is not None and a != b for a, b in pairs)


class Reporter:
    """Collects one file's assets: deduplicates, merges details, adds snippets.

    Two matches for the same algorithm and mode on one line are one asset; a
    later match only fills in details the first one lacked.
    """

    def __init__(
        self,
        path: PurePath,
        lines: list[str],
        detector: str,
        confidence: Confidence = Confidence.MEDIUM,
    ) -> None:
        self._path = str(path)
        self._lines = lines
        self._detector = detector
        self._confidence = confidence
        self._assets: dict[tuple[int, str, str | None, int], CryptoAsset] = {}

    @property
    def assets(self) -> list[CryptoAsset]:
        return list(self._assets.values())

    def add(
        self,
        line: int,
        parsed: Parsed | str,
        *,
        family: Family | None = None,
        key_size: int | None = None,
        curve: str | None = None,
        mode: str | None = None,
        digest: str | None = None,
        parameter_set: str | None = None,
        note: str = "",
        confidence: Confidence | None = None,
        security_use: bool = True,
    ) -> None:
        """Record one usage. Explicit arguments win over what ``parsed`` states."""
        if isinstance(parsed, str):
            parsed = Parsed(parsed)
        asset = CryptoAsset(
            algorithm=parsed.algorithm,
            file_path=self._path,
            line_number=line,
            detector=self._detector,
            confidence=confidence or self._confidence,
            snippet=make_snippet(self._lines, line),
            key_size=key_size or parsed.key_size,
            curve=curve or parsed.curve,
            mode=mode or parsed.mode,
            usage_family=family or parsed.family,
            note="; ".join(n for n in (note, parsed.note) if n),
            parameter_set=parameter_set or parsed.parameter_set,
            digest=digest or parsed.digest,
            security_use=security_use,
        )
        number = 0
        key = (line, asset.algorithm, asset.mode, number)
        existing = self._assets.get(key)
        while existing is not None and _differ(existing, asset):
            number += 1  # ``secp256r1,x25519`` on one line is two findings
            key = (line, asset.algorithm, asset.mode, number)
            existing = self._assets.get(key)
        if existing is None:
            self._assets[key] = asset
        else:
            self._assets[key] = replace(
                existing,
                key_size=existing.key_size or asset.key_size,
                curve=existing.curve or asset.curve,
                digest=existing.digest or asset.digest,
                parameter_set=existing.parameter_set or asset.parameter_set,
                usage_family=existing.usage_family or asset.usage_family,
            )
        self._weak_digest(line, asset)

    def _weak_digest(self, line: int, asset: CryptoAsset) -> None:
        """A weak digest inside a MAC, KDF or signature is its own finding."""
        if asset.digest not in _WEAK_DIGESTS:
            return
        key = (line, str(asset.digest), None, 0)
        if key in self._assets:
            return
        keyed = asset.usage_family in (Family.MAC, Family.KDF)
        self._assets[key] = replace(
            asset,
            algorithm=str(asset.digest),
            usage_family=asset.usage_family if keyed else Family.HASH,
            key_size=None,
            curve=None,
            mode=None,
            digest=None,
            parameter_set=None,
            note=f"digest inside {asset.algorithm}",
        )

    def library(self, line: int, name: str, note: str) -> None:
        self.add(line, name, family=Family.LIBRARY, confidence=Confidence.HIGH, note=note)


_SIGNS = re.compile(
    r"(?:\b|[a-z_.])(?:[Ss]ign|[Vv]erify)(?:er|ature|PSS|PKCS1v15|_ex|ASN1)?\s*\("
    r"|\bSignature\b|\b[RP]S(?:256|384|512)\b"
)
_ENCRYPTS = re.compile(
    r"encrypt|decrypt|oaep|wrap_?key|unwrap|RSA1_5|KeyTransport|Cipher\.getInstance", re.I
)


@lru_cache(maxsize=4)  # asked once per RSA call, always about the same file
def rsa_usage(code: str) -> tuple[Family | None, str]:
    """Infer what an RSA key in this file is for, from the rest of the file.

    A file that signs or verifies and never encrypts uses RSA for signatures,
    which carry no harvest-now-decrypt-later exposure. Anything less clear
    stays unpinned and is scored conservatively.
    """
    if _SIGNS.search(code) and not _ENCRYPTS.search(code):
        return Family.SIGNATURE, "scored as a signature key: this file signs and never encrypts"
    return None, ""


class SharedConstants:
    """Constants defined in one file and used in another (``Config.DIGEST``).

    Strict on purpose: only upper-case names, only values that name an
    algorithm or are a plausible key size, and only names that have a single
    value across the whole scan. Anything else stays unresolved.
    """

    _DEFINITION = re.compile(
        r"^(?![ \t]*(?://|#(?![ \t]*define)|\*|/\*)).*?\b([A-Z][A-Z0-9_]{2,})\b"
        r"(?:[ \t]*:[ \t]*[\w<>\[\]. ]+?|[ \t]+string|[ \t]+int)?"
        r"[ \t]*(?:=|:|\(|[ \t])[ \t]*(?:\"([^\"\n]{2,64})\"|'([^'\n]{2,64})'|(\d{2,5})\b)",
        re.MULTILINE,
    )
    _SIZES = frozenset({16, 24, 32, 128, 192, 256, 512, 768, 1024, 2048, 3072, 4096, 8192})

    def __init__(self) -> None:
        self._values: dict[str, set[str | int]] = {}

    def learn(self, content: str) -> None:
        for m in self._DEFINITION.finditer(content):
            text = m.group(2) or m.group(3)
            if text:
                if parse(text):
                    self._values.setdefault(m.group(1), set()).add(text)
            elif int(m.group(4)) in self._SIZES:
                self._values.setdefault(m.group(1), set()).add(int(m.group(4)))

    def get(self, name: str) -> str | int | None:
        values = self._values.get(name, set())
        return next(iter(values)) if len(values) == 1 else None


class Detector(ABC):
    """One source of CryptoAssets. Subclass and register with the engine.

    Contract: ``detect`` must only yield assets that trace to a concrete
    matched pattern at a real line — no speculative findings — and must
    never raise on malformed input (degrade to lower-confidence matching
    or yield nothing instead).
    """

    #: short stable identifier, used in reports and SARIF rule ids
    name: str = "base"

    #: whether constants from other files help this detector (see SharedConstants)
    learns_constants: bool = False
    shared: SharedConstants = SharedConstants()

    @abstractmethod
    def applies_to(self, path: PurePath) -> bool:
        """Whether this detector wants to see the file at ``path``."""

    @abstractmethod
    def detect(self, path: PurePath, content: str) -> Iterable[CryptoAsset]:
        """Yield every crypto asset matched in ``content``."""

    def detect_binary(self, path: PurePath, raw: bytes) -> Iterable[CryptoAsset]:
        """Yield assets in a file that is not text. Most detectors read text only."""
        return []


#: Algorithm keywords for the last-resort regex scan. Word-ish boundaries;
#: only names distinctive enough to be meaningful as bare tokens.
_FALLBACK_TOKENS: dict[str, str] = {
    "md5": "MD5",
    "sha1": "SHA-1",
    "sha-1": "SHA-1",
    "3des": "3DES",
    "des-ede3": "3DES",
    "blowfish": "BLOWFISH",
    "rc4": "RC4",
    "arcfour": "RC4",
    "chacha20": "CHACHA20",
    "ed25519": "EDDSA",
    "x25519": "ECDH",
    "secp256r1": "ECDSA",
    "prime256v1": "ECDSA",
    "secp384r1": "ECDSA",
    "kyber": "ML-KEM",
    "ml-kem": "ML-KEM",
    "dilithium": "ML-DSA",
    "ml-dsa": "ML-DSA",
    "sphincs": "SLH-DSA",
    "pbkdf2": "PBKDF2",
    "bcrypt": "BCRYPT",
    "scrypt": "SCRYPT",
    "argon2": "ARGON2",
}

_FALLBACK_RE = re.compile(
    r"(?<![A-Za-z0-9])("
    + "|".join(re.escape(t) for t in sorted(_FALLBACK_TOKENS, key=len, reverse=True))
    + r")(?![A-Za-z0-9])",
    re.IGNORECASE,
)


def regex_fallback_scan(path: PurePath, content: str, detector_name: str) -> Iterable[CryptoAsset]:
    """Last-resort scan for unparseable files: bare algorithm tokens, LOW confidence.

    Used when a language detector cannot parse a file it applies to. Every
    hit is honestly marked LOW — a token match proves nothing about usage.
    """
    lines = content.splitlines()
    seen: set[tuple[int, str]] = set()
    for i, line in enumerate(lines, start=1):
        for m in _FALLBACK_RE.finditer(line):
            algorithm = _FALLBACK_TOKENS[m.group(1).lower()]
            if (i, algorithm) in seen:
                continue
            seen.add((i, algorithm))
            yield CryptoAsset(
                algorithm=algorithm,
                file_path=str(path),
                line_number=i,
                detector=detector_name,
                confidence=Confidence.LOW,
                snippet=make_snippet(lines, i),
                note="token match in unparsed file",
            )
