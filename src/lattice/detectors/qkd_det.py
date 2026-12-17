"""Quantum key distribution (QKD) interfaces.

QKD delivers keys through dedicated hardware; applications fetch them from a
key-management node over the REST interface standardized as ETSI GS QKD 014.
Its paths are distinctive (``/api/v1/keys/<peer>/enc_keys``), so finding them
is precise. The finding is inventory: QKD is worth knowing about, and it is
not a substitute for ML-KEM in a post-quantum key-establishment requirement.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from pathlib import PurePath

from lattice.core.models import CryptoAsset, Family
from lattice.detectors.base import Detector, Reporter

_EXTENSIONS = frozenset(
    {
        ".py", ".java", ".kt", ".scala", ".js", ".mjs", ".ts", ".tsx", ".go", ".c", ".cc", ".cpp",
        ".h", ".hpp", ".rs", ".cs", ".rb", ".php", ".swift", ".sh", ".yaml", ".yml", ".json",
        ".toml", ".conf", ".cfg", ".ini", ".properties",
    }
)  # fmt: skip
_ETSI_014 = re.compile(r"/api/v1/keys/[^\s\"'`<]{0,120}?/?(?:enc_keys|dec_keys)\b")


class QkdDetector(Detector):
    """Finds clients of the ETSI GS QKD 014 key-delivery interface."""

    name = "qkd"

    def applies_to(self, path: PurePath) -> bool:
        return path.suffix.lower() in _EXTENSIONS

    def detect(self, path: PurePath, content: str) -> Iterable[CryptoAsset]:
        if "/api/v1/keys/" not in content:
            return []
        lines = content.splitlines()
        out = Reporter(path, lines, self.name)
        for number, line in enumerate(lines, start=1):
            if _ETSI_014.search(line) and not line.lstrip().startswith(("#", "//", "*")):
                out.add(
                    number,
                    "QKD",
                    family=Family.KEY_EXCHANGE,
                    note="ETSI GS QKD 014 key-delivery request",
                )
        return out.assets
