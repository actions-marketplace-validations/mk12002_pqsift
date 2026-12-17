"""``.gitignore`` matching: negation, anchoring, ``**`` and nested files.

Follows gitignore(5): the last matching pattern wins, deeper files override
shallower ones, and nothing below an ignored folder can be re-included.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path


def _translate(pattern: str) -> str:
    """Regular expression for one pattern, relative to its .gitignore's folder."""
    out, i = "", 0
    while i < len(pattern):
        ch = pattern[i]
        if pattern.startswith("**/", i) and (i == 0 or pattern[i - 1] == "/"):
            out += "(?:[^/]+/)*"
            i += 3
            continue
        if pattern.startswith("**", i):
            out += ".*"
            i += 2
            continue
        if ch == "*":
            out += "[^/]*"
        elif ch == "?":
            out += "[^/]"
        elif ch == "[":
            end = pattern.find("]", i + 2)
            if end < 0:
                out += r"\["
            else:
                body = pattern[i + 1 : end].replace("\\", "\\\\")
                out += "[" + ("^" + body[1:] if body[0] in "!^" else body) + "]"
                i = end
        elif ch == "\\" and i + 1 < len(pattern):
            i += 1
            out += re.escape(pattern[i])
        else:
            out += re.escape(ch)
        i += 1
    return out


@dataclass(frozen=True)
class _Rule:
    regex: re.Pattern[str]
    negated: bool
    folders_only: bool


def _rule(line: str) -> _Rule | None:
    line = line.rstrip("\n\r")
    while line.endswith(" ") and not line.endswith("\\ "):
        line = line[:-1]
    if not line or line.startswith("#") or len(line) > 1000 or line.count("*") > 12:
        return None
    negated = line.startswith("!")
    line = line[1:] if negated else line
    folders_only = line.endswith("/")
    line = line.rstrip("/")
    if not line:
        return None
    anchored = "/" in line
    body = _translate(line.lstrip("/"))
    try:
        regex = re.compile(body if anchored else "(?:.*/)?" + body)
    except re.error:
        return None
    return _Rule(regex, negated, folders_only)


class IgnoreRules:
    """The .gitignore files that apply to a scan, loaded as folders are visited."""

    def __init__(self, root: Path) -> None:
        self._root = root
        self._files: dict[Path, list[_Rule]] = {}
        self._above: list[Path] = []
        self._chains: dict[Path, list[tuple[int, list[_Rule]]]] = {}
        for folder in (root, *root.parents):
            if (folder / ".git").exists():  # patterns of the repository the root sits in
                chain = [p for p in (root, *root.parents) if p == folder or folder in p.parents]
                self._above = [p for p in reversed(chain) if p != root]
                break

    def _rules(self, folder: Path) -> list[_Rule]:
        if folder not in self._files:
            try:
                path = folder / ".gitignore"
                text = "" if path.is_symlink() else path.read_text("utf-8", errors="replace")
            except OSError:
                text = ""
            rules = [_rule(line) for line in text[:200_000].splitlines()]
            self._files[folder] = [r for r in rules if r is not None]
        return self._files[folder]

    def _chain(self, folder: Path) -> list[tuple[int, list[_Rule]]]:
        """Rules for the entries of ``folder``, deepest first, with their prefix length."""
        if folder not in self._chains:
            own = [(len(folder.as_posix().rstrip("/")) + 1, self._rules(folder))]
            if folder == self._root:
                above = [
                    (len(f.as_posix().rstrip("/")) + 1, self._rules(f))
                    for f in reversed(self._above)
                ]
            else:
                above = self._chain(folder.parent)
            self._chains[folder] = [(size, rules) for size, rules in own + above if rules]
        return self._chains[folder]

    def ignored(self, path: Path, is_dir: bool) -> bool:
        """Whether ``path`` is ignored. Its parent folders are assumed not to be."""
        chain = self._chain(path.parent)
        text = path.as_posix() if chain else ""
        for prefix, rules in chain:
            relative = text[prefix:]
            for rule in reversed(rules):
                if rule.folders_only and not is_dir:
                    continue
                if rule.regex.fullmatch(relative):
                    return not rule.negated
        return False
