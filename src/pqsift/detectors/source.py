"""Language-light source reading shared by the non-Python detectors.

Not a parser: a small set of exact, offset-preserving text operations that
remove the two biggest weaknesses of regex scanning.

1. Comments are blanked (string-aware), so commented-out code is not reported.
2. Call arguments are read with balanced brackets, so calls may span lines,
   and identifiers in them are resolved to the literals they were defined
   from: constants, map and object entries, enum constructors, array elements,
   default parameters, and wrapper-function arguments.

Resolution is file-local and deliberately shallow, with one exception: an
upper-case constant that has a single value across the scan. If a name could mean more
than a few values it resolves to nothing rather than to a guess.
"""

from __future__ import annotations

import bisect
import re
from functools import cached_property, lru_cache

from pqsift.detectors.base import LineIndex, SharedConstants, tame
from pqsift.detectors.source_fold import SourceFolder, unescape

#: ``(?<!\\)``: a quote that follows a backslash does not open a string. It also keeps
#: matching linear, because text without a closing quote is then tried only once.
_C_LIKE = re.compile(
    r"(?P<s>(?<!\\)\"(?:\\.|[^\"\\\n])*\"|(?<!\\)'(?:\\.|[^'\\\n])*'|(?<!\\)`(?:\\.|[^`\\])*`)"
    r"|(?P<c>//[^\n]*|/\*.*?(?:\*/|\Z))",
    re.DOTALL,
)
_HASH_LIKE = re.compile(
    r"(?P<s>(?<!\\)\"(?:\\.|[^\"\\\n])*\"|(?<!\\)'(?:\\.|[^'\\\n])*')|(?P<c>(?<![\w$&{])#[^\n]*)"
)
_PHP_LIKE = re.compile(
    r"(?P<s>(?<!\\)\"(?:\\.|[^\"\\])*\"|(?<!\\)'(?:\\.|[^'\\])*')"
    r"|(?P<c>//[^\n]*|#(?!\[)[^\n]*|/\*.*?(?:\*/|\Z))",
    re.DOTALL,
)
_STYLES = {"c": _C_LIKE, "hash": _HASH_LIKE, "php": _PHP_LIKE}

_NON_NEWLINE = re.compile(r"[^\n]")

#: a string or integer literal
_LITERAL = r"(?:\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'|`[^`$\n]*`|\d[\d_]*[uUlL]*)"
_DEFINITION = re.compile(
    r"(?:(?<![\w$])(?P<name>[A-Za-z_$][\w$]{0,127})|[\"'](?P<key>[\w.$-]+)[\"'])"
    r"(?P<brackets>\s*+\[\s*+\w*\s*+\])?"
    r"(?:\s*+\??:\s*+[A-Za-z_][\w.<>\[\], |]*?(?==))?"
    r"\s*+(?:=>|:=|=(?!=)|:(?!:)|,(?=\s*+[\"'])|\()\s*+"
    r"(?:\{\s*+|\[\s*+)?(?P<values>" + _LITERAL + r"(?:\s*+,\s*" + _LITERAL + r")*)"
)
_DEFINE = re.compile(r"^[ \t]*#[ \t]*define[ \t]+(\w+)[ \t]+(" + _LITERAL + r")", re.MULTILINE)
_ONE_LITERAL = re.compile(_LITERAL)
_FUNCTION = re.compile(
    r"(?<![\w$])(?P<name>[A-Za-z_$][\w$]{0,127})\s*+\((?P<params>[^(){};]{1,400})\)"
    r"\s*+(?:throws\s[\w., ]++|:\s*+[\w<>\[\]. |]++|->\s*+[\w<>&: ]++|[\w*.\[\]]+)?\s*+\{"
)
_NOT_FUNCTIONS = frozenset({"if", "for", "while", "switch", "catch", "return", "synchronized"})
_TRAILING_CALL = re.compile(
    r"(?:\.(?:v|value|name|toString|toLowerCase|toUpperCase|getValue|algorithm|id)(?:\(\))?)+$"
)

#: more candidate values than this means "unknown", not "all of them"
_MAX_VALUES = 4
_MAX_ARGS_SPAN = 4000
_MAX_CALL_SITES = 50
#: the arguments read in one file may add up to this many times its length
_READS = 10
_PUNCTUATION = re.compile(r"\\.|[\"'`()\[\]{},]", re.DOTALL)
_CALL = re.compile(r"(?<![\w$])([A-Za-z_$][\w$]*)\s*+\(")

Value = str | int


def _to_value(literal: str) -> Value:
    if literal[0] in "\"'`":
        return unescape(literal[1:-1])
    return int(re.sub(r"[_uUlL]", "", literal))


@lru_cache(maxsize=2)  # the language detector and the primitives detector both ask
def _blank_comments(content: str, style: str) -> str:
    def blank(m: re.Match[str]) -> str:
        return _NON_NEWLINE.sub(" ", m.group()) if m.group("c") else m.group()

    return _STYLES[style].sub(blank, content)


class Source:
    """One source file, with comments blanked and literals resolvable."""

    def __init__(
        self,
        content: str,
        style: str = "c",
        shared: SharedConstants | None = None,
        characters: bool = True,
    ) -> None:
        self._shared = shared or SharedConstants()
        self._passed: dict[tuple[int, int], list[Value]] = {}
        self._read = 0
        content = tame(content)
        self.raw_lines = content.splitlines()
        self.code = _blank_comments(content, style)
        self.index = LineIndex(content)
        #: works out assembled text; ``characters``: is ``'x'`` a character or a string?
        self._folder = SourceFolder(self.code, characters)

    @cached_property
    def tokens(self) -> str:
        """Code with string contents blanked too: for identifier-only matching."""

        def blank(m: re.Match[str]) -> str:
            if not m.group("s"):
                return m.group()
            text = m.group()
            return text[0] + _NON_NEWLINE.sub(" ", text[1:-1]) + text[-1]

        return _C_LIKE.sub(blank, self.code)

    def line_of(self, offset: int) -> int:
        return self.index.line_of(offset)

    # -- calls --------------------------------------------------------------

    def arguments(self, open_paren: int) -> list[str]:
        """Top-level arguments of the call whose ``(`` is at ``open_paren``."""
        depth, start, args = 0, open_paren + 1, []
        quote = ""
        # A file made of nested or unclosed calls must not cost its length squared.
        span = _MAX_ARGS_SPAN if self._read < _READS * len(self.code) + 200_000 else 200
        end = min(len(self.code), open_paren + span)
        i = end
        for m in _PUNCTUATION.finditer(self.code, open_paren, end):
            ch, i = m.group(), m.start()
            if len(ch) > 1:  # an escaped character
                continue
            if quote:
                if ch == quote:
                    quote = ""
            elif ch in "\"'`":
                quote = ch
            elif ch in "([{":
                depth += 1
            elif ch in ")]}":
                depth -= 1
                if depth == 0:
                    args.append(self.code[start:i].strip())
                    break
            elif depth == 1:
                args.append(self.code[start:i].strip())
                start = i + 1
        self._read += i - open_paren
        return [a for a in args if a] if args != [""] else []

    # -- literal resolution -------------------------------------------------

    @cached_property
    def _definitions(self) -> dict[str, list[Value]]:
        table: dict[str, list[Value]] = {}

        def add(name: str, values: list[Value]) -> None:
            bucket = table.setdefault(name, [])
            bucket.extend(v for v in values if v not in bucket)

        for m in _DEFINITION.finditer(self.code):
            values = [_to_value(v.group()) for v in _ONE_LITERAL.finditer(m.group("values"))]
            key = m.group("name") or m.group("key")
            if key in ("of", "entry", "asList"):  # Map.of("a", 1, "b", 2)
                for name, value in zip(values[::2], values[1::2], strict=False):
                    add(str(name), [value])
                continue
            # Only an array or struct initializer owns every literal in the list.
            add(key, values if m.group("brackets") or "{" in m.group() else values[:1])
        for m in _DEFINE.finditer(self.code):
            add(m.group(1), [_to_value(m.group(2))])
        return table

    @cached_property
    def _parameters(self) -> list[tuple[int, str, dict[str, int]]]:
        """(offset, function, parameter name -> position) for each function."""
        found = []
        for m in _FUNCTION.finditer(self.tokens):
            if m.group("name") in _NOT_FUNCTIONS:
                continue
            names: dict[str, int] = {}
            for position, part in enumerate(m.group("params").split(",")):
                part = part.split("=")[0].split(":")[0]
                words = re.findall(r"[\w$]+", part)
                if words:
                    names[words[-1]] = position
                    names.setdefault(words[0], position)  # Go writes "name type"
            found.append((m.start(), m.group("name"), names))
        return found

    def resolve(self, expression: str, offset: int = 0) -> list[Value]:
        """Literal values an expression can take; empty when unknown."""
        expression = expression.strip()
        computed = re.search(r"[(\[?]", expression) is not None
        if not computed and re.fullmatch(r"[\w$]+", expression):
            computed = self._folder.is_built_up(expression)
        folded = self._folder.values(expression, offset) if computed else []
        if folded:
            return folded
        values = self._resolve(expression, offset, depth=0)
        if len(values) > _MAX_VALUES:
            return []
        spelled = len(values) > 1 and all(isinstance(v, str) and len(v) == 1 for v in values if v)
        if expression and not computed and (not values or spelled):
            return self._folder.values(expression, offset) or values
        return values

    def _resolve(self, expression: str, offset: int, depth: int) -> list[Value]:
        if not expression or depth > 3:
            return []
        if re.fullmatch(_LITERAL, expression):
            return [_to_value(expression)]
        joined = self._join(expression, offset, depth)
        if joined is not None:
            return [joined]
        expression = _TRAILING_CALL.sub("", expression)
        names = [
            a or b for a, b in re.findall(r"([A-Za-z_$][\w$]*)|[\"']([^\"']+)[\"']", expression)
        ]
        if not names or len(names) > 5 or re.search(r"[+*/?]", expression):
            return []
        for name in reversed(names):
            if name in ("get", "this", "self", "static", "getOrDefault"):
                continue
            values = self._definitions.get(name)
            if values:
                return values
        passed = self._from_callers(names[0], offset, depth)
        if passed:
            return passed
        known = self._shared.get(names[-1])
        return [known] if known is not None else []

    def _join(self, expression: str, offset: int, depth: int) -> str | None:
        """``"AES" + MODE`` or a template literal, when every part is known."""
        if expression[0] == "`" and expression[-1] == "`" and "${" in expression:
            parts = re.split(r"\$\{([^{}]*)\}", expression[1:-1])
            parts = [p if i % 2 else f'"{p}"' for i, p in enumerate(parts)]
        elif "+" in expression:
            parts = re.split(r"\s*+\+\s*(?=(?:[^\"']*[\"'][^\"']*[\"'])*[^\"']*$)", expression)
        else:
            return None
        if not 1 < len(parts) <= 8:
            return None
        text = ""
        for part in parts:
            if part == '""':
                continue
            values = self._resolve(part.strip(), offset, depth + 1)
            if len(values) != 1:
                return None
            text += str(values[0])
        return text

    def _from_callers(self, name: str, offset: int, depth: int) -> list[Value]:
        """If ``name`` is a parameter, collect what the file passes for it."""
        position = bisect.bisect_right(self._parameters, offset, key=lambda f: f[0]) - 1
        if position < 0:
            return []
        start, function, params = self._parameters[position]
        if name not in params:
            return []
        key = (start, params[name])
        if key not in self._passed:
            self._passed[key] = []  # also stops a function that calls itself
            self._passed[key] = self._collect_passed(start, function, params[name], depth)
        return self._passed[key]

    def _collect_passed(self, start: int, function: str, index: int, depth: int) -> list[Value]:
        values: list[Value] = []
        for opening in self._call_sites.get(function, [])[:_MAX_CALL_SITES]:
            if opening[0] == start or len(values) > _MAX_VALUES:
                continue
            args = self.arguments(opening[1])
            if index < len(args):
                passed = self._resolve(args[index], opening[0], depth + 1)
                for value in passed or self._folder.values(args[index], opening[0]):
                    if value not in values:
                        values.append(value)
        return values

    @cached_property
    def _call_sites(self) -> dict[str, list[tuple[int, int]]]:
        """Function name -> (offset of the name, offset of its parenthesis)."""
        sites: dict[str, list[tuple[int, int]]] = {}
        for m in _CALL.finditer(self.tokens):
            sites.setdefault(m.group(1), []).append((m.start(), m.end() - 1))
        return sites

    def strings(self, expression: str, offset: int = 0) -> list[str]:
        found = [v for v in self.resolve(expression, offset) if isinstance(v, str)]
        if not found:  # ``const K = [109, 100, 53]`` resolves to numbers
            folded = self._folder.values(expression.strip(), offset)
            found = [v for v in folded if isinstance(v, str)]
        return found

    def integer(self, expression: str, offset: int = 0) -> int | None:
        """The single integer an expression resolves to, else None."""
        found = [v for v in self.resolve(expression, offset) if isinstance(v, int)]
        return found[0] if len(found) == 1 else None

    # -- variables ----------------------------------------------------------

    def assigned_to(self, offset: int) -> str | None:
        """Variable the expression at ``offset`` is assigned to, if any."""
        head = self.code[max(0, offset - 200) : offset]
        m = re.search(
            r"([A-Za-z_$][\w$]*)\s*+(?:,\s*+\w+\s*+)?(?::=|=)\s*+(?:[\w.]+\s*+\(\s*+)?$", head
        )
        return m.group(1) if m else None
