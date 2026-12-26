"""Making text from a scanned project safe to show.

File names and code belong to whoever wrote the project. On a terminal an escape
sequence can hide or rewrite output, in a CI log a line break can start a
workflow command, and a direction override can make code read differently from
what it is. None of them may reach a person unmarked.
"""

from __future__ import annotations

import re

#: control characters, line separators, and Unicode direction overrides
_UNSAFE = re.compile("[\x00-\x1f\x7f-\x9f\u2028\u2029\u200e\u200f\u202a-\u202e\u2066-\u2069]")


def printable(text: object) -> str:
    """``text`` on one line, with characters that act on the display spelled out."""
    return _UNSAFE.sub(lambda m: f"\\u{ord(m.group()):04x}", str(text))


_TEST_PATH = re.compile(
    r"(?:^|/)(?:__tests__|tests?|specs?|testing|testdata|regress|test[-_]?fixtures|fixtures|e2e)/"
    r"|(?:^|[/._-])(?:tests?|spec)(?:[._-][^/]*)?\.\w+$|Tests?\.\w+$",
)


def md_cell(text: object) -> str:
    """Untrusted text for one Markdown table cell: no line break, no column, no markup."""
    cleaned = printable(" ".join(str(text).split()))
    if cleaned in {"**missing**", ""}:
        return cleaned
    for character in "\\|`[]<>*_":
        cleaned = cleaned.replace(character, "\\" + character)
    return cleaned


def in_tests(path: str) -> bool:
    """Whether a file is a test or test data, going by its name."""
    return _TEST_PATH.search(path.replace("\\", "/")) is not None
