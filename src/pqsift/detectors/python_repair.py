"""Get a syntax tree out of Python source that this interpreter cannot parse.

Old cryptography lives in old code, and one ``print "done"`` makes ``ast.parse``
reject a whole Python 2 file. Two steps, neither of which moves a line:

1. Python 2 spellings are rewritten to what Python 3 accepts.
2. A line that still does not parse is blanked, and parsing is tried again.

The result is only read for calls and names. It is never run or written back.
"""

from __future__ import annotations

import ast
import re

#: tries per file, and characters parsed over all of them, so that a hostile
#: file cannot cost more than a few ordinary ones
_MAX_TRIES = 40
_MAX_PARSED = 3_000_000
#: longer lines are data or generated code, and are left as they are
_MAX_LINE = 400

_START = r"^([ \t]*(?:[^#'\"]*:[ \t]*)?)"
#: (word a line must contain, pattern, replacement), applied to one line at a time
_PYTHON_2 = tuple(
    (word, re.compile(pattern), replacement)
    for word, pattern, replacement in (
        # print >>f, "x"   and   print "x", y   but not   print = 3   or   print (x)
        ("print", _START + r"print[ \t]*>>(.+)$", r"\1(\2)"),
        ("print", _START + r"print[ \t]+(?![ \t=(.,)])(.+)$", r"\1(\2)"),
        ("except", r"^([ \t]*except\b[^:#]*),[ \t]*([A-Za-z_]\w*)[ \t]*:", r"\1 as \2:"),
        ("raise", _START + r"raise[ \t]+([\w.]+)[ \t]*,(.+)$", r"\1raise \2(\3)"),
        ("exec", _START + r"exec[ \t]+(?![ \t=(.,)])(.+)$", r"\1(\2)"),
        ("0", r"(?<![\w.])0([0-7]+)[lL]?(?![\w.])", r"0o\1"),
        ("", r"(?<![\w.])(0[xX][0-9a-fA-F]+|\d+)[lL](?!\w)", r"\1"),
        ("", r"(?<!\w)[uU][rR](?=['\"])", "r"),
        ("<>", r"<>", "!="),
        ("`", r"`([^`]+)`", r"repr(\1)"),
    )
)


def _modernize(line: str) -> str:
    if len(line) > _MAX_LINE:
        return line
    for word, pattern, replacement in _PYTHON_2:
        if word in line:
            line = pattern.sub(replacement, line)
    return line


def parse(content: str) -> tuple[ast.AST | None, list[int]]:
    """A tree, or None, and the 1-based numbers of the lines that had to be left out."""
    text = content.removeprefix("\ufeff").replace("\x00", " ").replace("\f", " ")
    tree, _error = _try(text)
    if tree is not None:
        return tree, []
    # Python 2 let tabs and spaces mix
    lines = [_modernize(line.rstrip("\r").expandtabs(8)) for line in text.split("\n")]
    dropped: list[int] = []
    budget = _MAX_PARSED
    for _ in range(_MAX_TRIES):
        budget -= len(text)
        tree, error = _try("\n".join(lines))
        if tree is not None:
            return tree, sorted(dropped)
        number = error.lineno if error is not None else None
        if number is None or budget < 0:
            break
        number = min(max(number, 1), len(lines))
        while number > 1 and (number in dropped or not lines[number - 1].strip()):
            number -= 1  # "expected an indented block": the line above is the odd one
        if number in dropped or not lines[number - 1].strip():
            break
        line = lines[number - 1]
        indent = line[: len(line) - len(line.lstrip())]
        following = next((rest for rest in lines[number:] if rest.strip()), "")
        # Keep the block that a broken ``def`` or ``if`` line opened.
        opens = len(following) - len(following.lstrip()) > len(indent)
        lines[number - 1] = indent + ("if 1:" if opens else "pass")
        dropped.append(number)
    return None, sorted(dropped)


def _try(text: str) -> tuple[ast.AST | None, SyntaxError | None]:
    try:
        return ast.parse(text), None
    except SyntaxError as error:
        return None, error
    except (ValueError, RecursionError, MemoryError):
        return None, None
