"""Names registered for SSH and SASL in program text, in any language.

SSH programs choose their algorithms with lists of registered names
(``"mlkem768x25519-sha256,curve25519-sha256"``). The names are unique to SSH,
so a string made of nothing else is a real choice. Each algorithm is reported
once per file, at its first place: the same name is usually repeated in tables.

SASL logins (mail, Kafka, databases) work the same way: ``"CRAM-MD5"`` is HMAC
with MD5, ``"SCRAM-SHA-256"`` is PBKDF2 and HMAC with SHA-256.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import replace
from pathlib import PurePath

from pqsift.core.models import CryptoAsset, Family
from pqsift.detectors.base import Detector, Reporter
from pqsift.detectors.source import Source
from pqsift.rules.names import parse

_STYLE = {".py": "hash", ".rb": "hash", ".php": "php"}
_SUFFIXES = frozenset(
    {
        ".c", ".h", ".cc", ".cpp", ".hpp", ".cs", ".go", ".java", ".js", ".kt", ".m", ".mm", ".php",
        ".py", ".rb", ".rs", ".scala", ".swift", ".ts",
    }
)  # fmt: skip
_NAME = (
    r"(?:mlkem768x25519|mlkem768nistp256|mlkem1024nistp384|sntrup761x25519|curve25519|curve448)-sha\d+"
    r"|ecdh-sha2-nistp\d+|diffie-hellman-group(?:\d+|-exchange)-sha\d+"
    r"|aes(?:128|192|256)-(?:ctr|cbc|gcm)|3des-cbc|blowfish-cbc|cast128-cbc|arcfour(?:128|256)"
    r"|chacha20-poly1305(?=@)|ssh-(?:rsa|dss|ed25519|ed448)|rsa-sha2-(?:256|512)"
    r"|ecdsa-sha2-nistp\d+|hmac-sha2-(?:256|512)|hmac-(?:md5|sha1)(?:-96)?(?=-etm|@)"
)
_ONE = rf"(?:sk-|webauthn-sk-)?(?:{_NAME})(?:-cert-v0[01])?(?:-etm)?(?:@[a-z.]+)?"
#: a public key written into the program
_PUBLIC_KEY = re.compile(
    r"\b(ssh-rsa|ssh-dss|ssh-ed25519|ecdsa-sha2-nistp(?:256|384|521)) AAAA[A-Za-z0-9+/]{60,}"
)
_LIST = re.compile(rf"[\"']((?:{_ONE})(?:\s*+,\s*+(?:{_ONE}))*)\s*+,?[\"']")
_SASL = re.compile(
    r"[\"'](?:AUTH[ =])?(SCRAM-SHA-(?:1|256|512)|CRAM-MD5|DIGEST-MD5)(?:-PLUS)?[\"']"
)
_HINT = re.compile(r"-sha2?-?\d|ssh-|-ctr|-cbc|SCRAM-SHA-|-MD5")


class ProtocolDetector(Detector):
    """Detector for SSH and SASL algorithm names in source code."""

    name = "protocol"

    def applies_to(self, path: PurePath) -> bool:
        return path.suffix.lower() in _SUFFIXES

    def detect(self, path: PurePath, content: str) -> Iterable[CryptoAsset]:
        if not _HINT.search(content):
            return []
        src = Source(content, _STYLE.get(path.suffix.lower(), "c"), characters=False)
        out = Reporter(path, src.raw_lines, self.name)
        seen: set[object] = set()
        for m in _PUBLIC_KEY.finditer(src.code):
            for parsed in parse(m.group(1)):
                note = "SSH public key embedded in source"
                out.add(src.line_of(m.start()), replace(parsed, digest=None), note=note)
        for m in _LIST.finditer(src.code):
            names = re.split(r"\s*+,\s*", m.group(1))
            for name in names:
                for parsed in parse(re.sub(r"^(?:webauthn-)?sk-|-cert-v0[01]", "", name)):
                    if name.startswith("ssh-rsa") and len(names) == 1:
                        parsed = replace(parsed, digest=None)  # the name of a key type as well
                    if parsed not in seen:
                        seen.add(parsed)
                        out.add(src.line_of(m.start()), parsed, note=f"SSH algorithm '{name}'")
        for m in _SASL.finditer(src.code):
            name = m.group(1)
            if name in seen:
                continue
            seen.add(name)
            digest = (
                "MD5" if name.endswith("MD5") else parse(name.removeprefix("SCRAM-"))[0].algorithm
            )
            line, note = src.line_of(m.start()), f"SASL login mechanism '{name}'"
            if name == "DIGEST-MD5":
                out.add(line, "MD5", family=Family.HASH, note=note)
            else:
                out.add(line, "HMAC", family=Family.MAC, digest=digest, note=note)
            if name.startswith("SCRAM"):
                out.add(line, "PBKDF2", family=Family.KDF, digest=digest, note=note)
        return out.assets
