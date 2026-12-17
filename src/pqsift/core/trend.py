"""Progress over time: the key numbers of several stored CBOMs side by side."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

from pqsift.core.diff import CbomLoadError, property_name


@dataclass(frozen=True)
class Point:
    """One stored scan."""

    label: str
    date: str
    score: str
    priorities: str
    key_establishment: str


def load_point(path: Path) -> Point:
    """Read the summary numbers pqsift stores in every CBOM it writes."""
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        raise CbomLoadError(f"{path}: not a readable CBOM JSON ({exc})") from exc
    if not isinstance(doc, dict) or doc.get("bomFormat") != "CycloneDX":
        raise CbomLoadError(f"{path}: missing CycloneDX bomFormat marker")
    raw = doc.get("properties")
    properties = {
        property_name(p.get("name")): str(p.get("value"))
        for p in (raw if isinstance(raw, list) else [])
        if isinstance(p, dict)
    }
    if "pqsift:readinessScore" not in properties:
        raise CbomLoadError(f"{path}: not written by pqsift")
    metadata = doc.get("metadata")
    stamp = str(metadata.get("timestamp", "")) if isinstance(metadata, dict) else ""
    return Point(
        label=path.name,
        date=stamp[:10],
        score=properties["pqsift:readinessScore"],
        priorities=properties.get("pqsift:summary", "-"),
        key_establishment=_percent(properties.get("pqsift:keyEstablishment", "")),
    )


def _percent(text: str) -> str:
    counts = [int(n) for n in re.findall(r"=(\d+)", text)]
    if len(counts) != 3 or not sum(counts):
        return "-"
    return f"{100 * (counts[1] + counts[2]) // sum(counts)}%"


def render(points: list[Point]) -> str:
    """Aligned text table, oldest first."""
    rows = [("date", "score", "pq key est.", "priorities", "file")]
    rows += [
        (p.date, p.score, p.key_establishment, p.priorities, p.label)
        for p in sorted(points, key=lambda p: (p.date, p.label))
    ]
    widths = [max(len(row[i]) for row in rows) for i in range(len(rows[0]))]
    return "".join(
        "  ".join(cell.ljust(w) for cell, w in zip(row, widths, strict=True)).rstrip() + "\n"
        for row in rows
    )
