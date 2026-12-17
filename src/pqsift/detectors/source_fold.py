"""Constant folding for the C-like languages: the value of a text expression.

The counterpart of ``python_fold`` for Java, C#, JavaScript, TypeScript, Go
and their relatives: ``new String(new char[]{'M','D','5'})``,
``["m","d","5"].join("")``, ``new StringBuilder("5DM").reverse().toString()``,
``atob("bWQ1")``, and small local helpers that undo a XOR.

A small expression parser plus a fixed list of pure text operations. Nothing
of the scanned program is run: an unknown name, method or statement makes the
whole expression unknown, and the work per file is bounded.
"""

from __future__ import annotations

import base64
import binascii
import bisect
import re
from collections.abc import Callable
from typing import Any

_MAX_STEPS = 60_000
_MAX_LENGTH = 1024
_MAX_DEPTH = 24
_MAX_DEFINITIONS = 20_000


class Unknown(Exception):
    """The expression has no value that can be read from the source."""


class Char(str):
    """A Java, C# or Go character: text when joined, a number when computed with."""

    __slots__ = ()


_TOKEN = re.compile(
    r"\s*+(?:(?P<str>@?\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'|`(?:\\.|[^`\\])*`)"
    r"|(?P<num>0[xX][0-9a-fA-F_]+|\d[\d_]*)[uUlLnL]*"
    r"|(?P<name>[A-Za-z_$][\w$]*)"
    r"|(?P<op>>>>|\?\?|\|\||&&|===|!==|==|!=|<=|>=|<<|>>|=>|->|\+\+|--|\+=|:=|\?\.|::|\.\.\."
    r"|[-+*/%^&|~!<>=?:.,;(){}\[\]]))"
)
_ESCAPE = re.compile(r"\\(?:x([0-9a-fA-F]{2})|u([0-9a-fA-F]{4})|u\{([0-9a-fA-F]{1,5})\}|(.))", re.S)
_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "0": "\0", "b": "\b"}
_PRECEDENCE = {
    "??": 1, "||": 1, "&&": 2, "|": 3, "^": 4, "&": 5, "==": 6, "===": 6, "!=": 6, "!==": 6,
    "<": 7, ">": 7, "<=": 7, ">=": 7, "<<": 8, ">>": 8, ">>>": 8, "+": 9, "-": 9,
    "*": 10, "/": 10, "%": 10,
}  # fmt: skip
_CAST = re.compile(r"\(\s*+(char|byte|int|long|String|string|short|rune|const char ?\*)\s*+\)\s*")
_ARRAY_LITERAL = re.compile(r"(?:\[\s*+\w*\s*+\])\s*+(?:\w+\s*+)?\{|\[\s*+\d*\s*+\]\s*+\w+\s*+\{")
_TYPED_ARRAY = re.compile(
    r"\s*+(?:\[\s*+(?:\.\.\.|\d*)\s*+\])+\s*+(?:byte|rune|string|int|uint8)?\s*+\{"
)
_NEW = re.compile(r"\s*+([\w.]+)\s*+(?:<[^<>(){};]*>)?")

_DEFINITION = re.compile(
    r"(?<![\w$.])(?:this\s*+\.\s*+)?(?P<name>[A-Za-z_$][\w$]*)\s*+(?:\[\s*+\w*\s*+\]\s*+)?"
    r"(?::\s*+[A-Za-z_][\w.<>\[\]| ]{0,60}?)?\s*+(?P<op>\+=|:=|=)(?![=>])"
    r"|(?<![\w$.])(?P<owner>[A-Za-z_$][\w$]*)\s*+\.\s*+(?:append|Append|push|insert)\s*+\("
)
_FUNCTION = re.compile(
    r"(?<![\w$.])(?P<name>[A-Za-z_$][\w$]*)\s*+(?:=\s*+(?:async\s+)?(?:function\s*+[\w$]*\s*+)?)?"
    r"\((?P<params>[^(){};]{0,300})\)\s*+(?P<arrow>=>\s*+)?"
    r"(?:throws\s[\w., ]{1,80}|:\s*+[\w<>\[\]. |]{1,60}|[\w*.\[\]]{1,40}\s*+)?(?P<open>\{)?"
)
_ARROW = re.compile(
    r"(?<![\w$.])(?P<name>[A-Za-z_$][\w$]*)\s*+=\s*+(?P<param>[A-Za-z_$][\w$]*)\s*+=>\s*+(?P<open>\{)?"
)
_KEYWORDS = frozenset(
    {"if", "for", "while", "switch", "catch", "return", "new", "function", "else", "do", "throw",
     "case", "typeof", "await", "delete", "in", "of", "instanceof", "sizeof", "using", "lock"}
)  # fmt: skip
_DECLARATION = re.compile(
    r"\s*+(?:(?:final|const|let|var|static|unsigned|readonly)\s+)*"
    r"(?:(?!return\b|throw\b|new\b|else\b|if\b|for\b|while\b)[A-Za-z_][\w.]*(?:<[^<>;]*>)?"
    r"(?:\s*+\[\s*+\])*\s+)?(?P<name>[A-Za-z_$][\w$]*)\s*+(?:\[\s*+\]\s*+)?(?::\s*+[\w<>\[\]]+\s*+)?"
    r"(?P<op>\+=|:=|=)(?!=)"
)
_INDEXED_SET = re.compile(
    r"\s*+(?P<name>[A-Za-z_$][\w$]*)\s*+\[(?P<index>[^\[\]]{1,60})\]\s*+(?P<op>\^?=)(?!=)"
)
_FOR_EACH = re.compile(
    r"\s*+for(?:each)?\s*+\(\s*+(?:final\s+|const\s+|let\s+|var\s+)?(?:[\w.\[\]]+\s+)?"
    r"(?P<name>[A-Za-z_$][\w$]*)\s*+(?::|\bof\b|\bin\b)"
    r"|\s*+for\s+_\s*+,\s*+(?P<go>\w+)\s*+:=\s*+range\b"
)
_FOR = re.compile(r"\s*+for\s*+\(")
_IDENTIFIER = re.compile(r"[A-Za-z_$][\w$]*")

Node = tuple[Any, ...]


class SourceFolder:
    """Folds expressions of one source file (comments already blanked)."""

    def __init__(self, code: str, characters: bool) -> None:
        self._code = code
        #: whether ``'x'`` is a character (Java, C#, C, Go) or a string (JavaScript)
        self._characters = characters
        self._steps = 0
        self._definitions: dict[str, list[tuple[int, str, int]]] | None = None
        self._functions: dict[str, tuple[list[str], int, bool] | None] = {}
        self._active: set[tuple[str, int]] = set()

    def is_built_up(self, name: str) -> bool:
        """Whether ``name += ...`` or ``name.append(...)`` occurs."""
        return any(kind in ("+=", "call") for _, kind, _ in self._index().get(name, []))

    def values(self, expression: str, offset: int = 0) -> list[str | int]:
        """Like ``value``; both sides of ``test ? a : b`` when the test is unknown."""
        try:
            node, _ = _Parser(expression, self._characters).expression(0)
        except (Unknown, ValueError, RecursionError):
            return []
        found = self._value(node, offset)
        if found is None and node[0] == "ternary":
            sides = [self._value(side, offset) for side in node[2:]]
            return list(dict.fromkeys(s for s in sides if s is not None and s != ""))
        return [found] if found is not None and found != "" else []

    def _value(self, node: Node, offset: int) -> str | int | None:
        try:
            found = self._eval(node, {}, offset, 0)
            if isinstance(found, list):
                found = _text(found).split("\0")[0]  # C strings end at the first NUL
        except (Unknown, ValueError, TypeError, LookupError, ArithmeticError, RecursionError):
            return None
        return str(found) if isinstance(found, str) else found

    # -- definitions -------------------------------------------------------------

    def _index(self) -> dict[str, list[tuple[int, str, int]]]:
        """name -> [(offset, operator, offset of the value)] in order."""
        if self._definitions is None:
            self._definitions = {}
            for count, m in enumerate(_DEFINITION.finditer(self._code)):
                if count > _MAX_DEFINITIONS:
                    break
                if m.group("owner"):
                    entry = (m.start(), "call", m.start("owner"))
                    self._definitions.setdefault(m.group("owner"), []).append(entry)
                else:
                    entry = (m.start(), m.group("op"), m.end())
                    self._definitions.setdefault(m.group("name"), []).append(entry)
            for m in _FUNCTION.finditer(self._code):
                name = m.group("name")
                if name in _KEYWORDS or not (m.group("open") or m.group("arrow")):
                    continue
                known = name in self._functions
                start = m.start("open") if m.group("open") else m.end("arrow")
                entry_ = (_parameters(m.group("params")), start, bool(m.group("open")))
                self._functions[name] = None if known else entry_
            for m in _ARROW.finditer(self._code):  # ``const f = s => ...``
                start = m.start("open") if m.group("open") else m.end()
                self._functions.setdefault(
                    m.group("name"), ([m.group("param")], start, bool(m.group("open")))
                )
        return self._definitions

    def _variable(self, name: str, offset: int, depth: int) -> Any:
        """The nearest definition before ``offset``, with what was appended since."""
        entries = self._index().get(name, [])
        if not entries or depth > _MAX_DEPTH:
            raise Unknown
        before = entries[: bisect.bisect_left(entries, offset, key=lambda e: e[0])] or entries
        start = max((i for i, e in enumerate(before) if e[1] in ("=", ":=")), default=None)
        if start is None:
            raise Unknown
        key = (name, before[start][0])
        if key in self._active or len(before) - start > 64:
            raise Unknown
        self._active.add(key)
        try:
            found = self._at(before[start][2], {}, before[start][0], depth)
            for at, kind, value_at in before[start + 1 :]:
                if kind == "call":
                    found = self._at(value_at, {name: found}, at, depth)
                else:
                    found = _add(found, self._at(value_at, {}, at, depth))
        finally:
            self._active.discard(key)
        return found

    def _at(self, position: int, env: dict[str, Any], offset: int, depth: int) -> Any:
        node, _ = _Parser(self._code, self._characters).expression(position)
        return self._eval(node, env, offset, depth)

    # -- evaluation ----------------------------------------------------------------

    def _eval(self, node: Node, env: dict[str, Any], offset: int, depth: int) -> Any:
        self._steps += 1
        if self._steps > _MAX_STEPS or depth > _MAX_DEPTH:
            raise Unknown
        found = getattr(self, f"_eval_{node[0]}")(node, env, offset, depth + 1)
        if isinstance(found, (str, list)) and len(found) > _MAX_LENGTH:
            raise Unknown
        if isinstance(found, int) and abs(found) > 1 << 64:
            raise Unknown
        return found

    def _eval_lit(self, node: Node, _env: dict[str, Any], _offset: int, _depth: int) -> Any:
        return node[1]

    def _eval_name(self, node: Node, env: dict[str, Any], offset: int, depth: int) -> Any:
        return env[node[1]] if node[1] in env else self._variable(node[1], offset, depth)

    def _eval_array(self, node: Node, env: dict[str, Any], offset: int, depth: int) -> Any:
        return [self._eval(item, env, offset, depth) for item in node[1]]

    def _eval_lambda(self, _node: Node, _env: dict[str, Any], _offset: int, _depth: int) -> Any:
        raise Unknown

    def _eval_template(self, node: Node, env: dict[str, Any], offset: int, depth: int) -> str:
        return "".join(str(self._eval(part, env, offset, depth)) for part in node[1])

    def _eval_ternary(self, node: Node, env: dict[str, Any], offset: int, depth: int) -> Any:
        chosen = node[2] if self._eval(node[1], env, offset, depth) else node[3]
        return self._eval(chosen, env, offset, depth)

    def _eval_unary(self, node: Node, env: dict[str, Any], offset: int, depth: int) -> Any:
        value = _number(self._eval(node[2], env, offset, depth))
        return {"-": -value, "~": ~value, "+": value, "!": int(not value)}[node[1]]

    def _eval_cast(self, node: Node, env: dict[str, Any], offset: int, depth: int) -> Any:
        value = self._eval(node[2], env, offset, depth)
        if node[1] == "char":
            return Char(chr(_number(value) & 0xFFFF))
        if node[1] in ("byte", "int", "long", "short", "rune"):
            return _number(value) & 0xFF if node[1] == "byte" else _number(value)
        return value

    def _eval_bin(self, node: Node, env: dict[str, Any], offset: int, depth: int) -> Any:
        _, op, left_node, right_node = node
        if op in ("??", "||"):  # ``process.env.HASH || "md5"``: the default is a real use
            try:
                return self._eval(left_node, env, offset, depth)
            except Unknown:
                return self._eval(right_node, env, offset, depth)
        left = self._eval(left_node, env, offset, depth)
        right = self._eval(right_node, env, offset, depth)
        if op == "+":
            return _add(left, right)
        if op in ("==", "===", "!=", "!=="):
            return int((left == right) == (op[0] == "="))
        return _arithmetic(op, _number(left), _number(right))

    def _eval_index(self, node: Node, env: dict[str, Any], offset: int, depth: int) -> Any:
        owner = self._eval(node[1], env, offset, depth)
        index = _number(self._eval(node[2], env, offset, depth))
        if index < 0:
            raise Unknown
        return self._character(owner[index]) if isinstance(owner, str) else owner[index]

    def _character(self, text: str) -> str:
        return Char(text) if self._characters else text

    def _eval_member(self, node: Node, env: dict[str, Any], offset: int, depth: int) -> Any:
        if node[2] in ("length", "Length"):
            return len(self._eval(node[1], env, offset, depth))
        if node[1][0] == "name":  # ``this.name``, ``Config.name``
            return self._variable(node[2], offset, depth)
        raise Unknown

    def _eval_new(self, node: Node, env: dict[str, Any], offset: int, depth: int) -> Any:
        kind, args = node[1].rsplit(".", 1)[-1], node[2]
        if kind in ("StringBuilder", "StringBuffer") and not args:
            return ""
        if kind in ("ArrayList", "List", "Array") and not args:
            return []
        if kind in ("String", "string", "StringBuilder", "StringBuffer") and args:
            first = self._eval(args[0], env, offset, depth)
            return "" if isinstance(first, int) else _text(first)
        if kind in ("Uint8Array", "ArrayList", "List") and args:
            return self._eval(args[0], env, offset, depth)
        raise Unknown

    def _eval_allocate(self, node: Node, env: dict[str, Any], offset: int, depth: int) -> Any:
        size = _number(self._eval(node[1], env, offset, depth))
        if not 0 <= size <= _MAX_LENGTH:
            raise Unknown
        return [0] * size

    # -- calls ---------------------------------------------------------------------

    def _eval_call(self, node: Node, env: dict[str, Any], offset: int, depth: int) -> Any:
        function, arg_nodes = node[1], node[2]

        def args() -> list[Any]:
            return [self._eval(a, env, offset, depth) for a in arg_nodes]

        if function[0] == "name":
            return self._plain_call(function[1], args, depth)
        if function[0] != "member":
            raise Unknown
        method = function[2]
        lowered = method.lower()
        if lowered in ("getproperty", "getordefault", "getenvironmentvariable", "optstring"):
            if len(arg_nodes) == 2:
                return self._eval(arg_nodes[1], env, offset, depth)
            raise Unknown
        if lowered in ("orelse", "valueor", "unwrap_or") and len(arg_nodes) == 1:
            return self._eval(arg_nodes[0], env, offset, depth)
        static = self._static_call(_dotted(function), args)
        if static is not None:
            return static
        self._index()
        if method in self._functions and function[1][0] == "name":
            return self._local(method, args(), depth)
        owner = self._eval(function[1], env, offset, depth)
        if method in ("map", "forEach") and arg_nodes and isinstance(owner, list):
            return [
                self._apply(arg_nodes[0], [x, i], env, offset, depth) for i, x in enumerate(owner)
            ]
        return self._method(owner, method, args())

    def _apply(self, node: Node, items: list[Any], env: dict[str, Any], offset: int, d: int) -> Any:
        if node[0] == "lambda":
            return self._eval(
                node[2], {**env, **dict(zip(node[1], items, strict=False))}, offset, d
            )
        if node[0] == "name":
            return self._plain_call(node[1], lambda: items[:1], d)
        if _dotted(node) == "String.fromCharCode":
            return chr(_number(items[0]))
        raise Unknown

    def _plain_call(self, name: str, args: Callable[[], list[Any]], depth: int) -> Any:
        self._index()
        if name in self._functions:
            return self._local(name, args(), depth)
        if name == "atob":
            return _text(_base64(args()[0]))
        if name in ("String", "string"):  # JavaScript and Go conversions
            return _text(args()[0])
        if name in ("parseInt", "Number"):
            return int(*args()[:2])
        if name in ("chr", "Char"):
            return Char(chr(_number(args()[0])))
        raise Unknown

    @staticmethod
    def _static_call(dotted: str, args: Callable[[], list[Any]]) -> Any:
        """Functions known by their full name; None if this is not one."""
        if not dotted:
            return None
        tail = ".".join(dotted.split(".")[-2:])
        if tail in ("String.fromCharCode", "String.fromCodePoint"):
            return "".join(chr(_number(a)) for a in args())
        if tail in ("String.valueOf", "Character.toString", "String.copyValueOf", "string.Concat",
                    "String.Concat"):  # fmt: skip
            return "".join(_text(a) if isinstance(a, list) else str(a) for a in args())
        if tail in ("String.join", "String.Join", "string.Join"):
            glue, *parts = args()
            items = parts[0] if len(parts) == 1 and isinstance(parts[0], list) else parts
            return str(glue).join(map(str, items))
        if tail == "strings.Join":
            items, glue = args()
            return str(glue).join(map(str, items))
        if tail in ("strings.ToLower", "strings.ToUpper", "strings.TrimSpace"):
            text = str(args()[0])
            return {"L": text.lower(), "U": text.upper()}.get(tail[10], text.strip())
        if tail in ("Arrays.asList", "List.of", "Array.of", "Stream.of"):
            return args()
        if tail == "Array.from":
            return list(args()[0])
        if tail == "Buffer.from":
            data, *encoding = args()
            if encoding and encoding[0] in ("base64", "base64url"):
                return _base64(data)
            if encoding and encoding[0] == "hex":
                return list(binascii.unhexlify(data))
            return _bytes(data)
        if re.search(r"(?:^|\.)(?:Convert\.FromBase64String|StdEncoding\.DecodeString|Base64\.decode"
                     r"|Base64\.decodeBase64|Base64\.getDecoder\.decode)$", dotted):  # fmt: skip
            return _base64(args()[0])
        if re.search(r"(?:Convert\.FromHexString|hex\.DecodeString|Hex\.decodeHex|Hex\.decode"
                     r"|HexFormat\.of\.parseHex|DatatypeConverter\.parseHexBinary)$", dotted):  # fmt: skip
            return list(binascii.unhexlify(_text(args()[0])))
        if dotted.endswith(".GetString") and "Encoding" in dotted:
            return _text(args()[0])
        if dotted.endswith(".GetBytes") and "Encoding" in dotted:
            return _bytes(args()[0])
        return None

    def _method(self, owner: Any, method: str, args: list[Any]) -> Any:  # noqa: C901
        name = method.lower()
        if name in ("append", "push"):
            if isinstance(owner, list):
                return owner + args
            return owner + (_text(args[0]) if isinstance(args[0], list) else str(args[0]))
        if name == "insert" and isinstance(owner, str):
            return owner[: args[0]] + str(args[1]) + owner[args[0] :]
        if name == "reverse":
            return owner[::-1]
        if name == "join" and isinstance(owner, list):
            return str(args[0] if args else ",").join(map(str, owner))
        if name == "concat":
            return owner + args[0]
        if name == "tostring":
            return _text(owner) if not isinstance(owner, int) else _in_base(owner, args)
        if name == "spread":
            return list(owner)
        if name in ("toarray", "values", "intern", "asstring", "chars", "normalize"):
            return owner
        if name == "getbytes":
            return _bytes(owner)
        if not isinstance(owner, str):
            if name in ("slice", "subarray"):
                return owner[_slice(args)]
            raise Unknown
        if name == "tochararray":
            return [self._character(c) for c in owner]
        if name == "split":
            return list(owner) if not args or args[0] == "" else owner.split(str(args[0]))
        if name in ("replace", "replaceall"):
            if not args[0] or len(str(args[1])) > 16:
                raise Unknown
            first_only = not self._characters and method == "replace"
            return owner.replace(str(args[0]), str(args[1]), 1 if first_only else -1)
        if method == "Substring" or name == "substr":  # start, length
            return owner[args[0] :][: args[1] if len(args) > 1 else None]
        if name in ("substring", "slice"):
            return owner[_slice(args)]
        if name in ("charat", "at"):
            return self._character(owner[args[0]])
        if name in ("charcodeat", "codepointat"):
            return ord(owner[args[0] if args else 0])
        if name in ("tolowercase", "tolower", "tolowerinvariant"):
            return owner.lower()
        if name in ("touppercase", "toupper", "toupperinvariant"):
            return owner.upper()
        if name in ("trim", "strip"):
            return owner.strip()
        raise Unknown

    # -- local helper functions --------------------------------------------------------

    def _local(self, name: str, args: list[Any], depth: int) -> Any:
        entry = self._functions.get(name)
        if entry is None or depth > _MAX_DEPTH:
            raise Unknown
        parameters, start, has_body = entry
        env = dict(zip(parameters, args, strict=False))
        if not has_body:
            return self._at(start, env, start, depth)
        found, _ = _Runner(self, self._code, self._characters, start, depth).block(start, env, True)
        if found is None:
            raise Unknown
        return found


class _Runner:
    """Follows the plain statements of one small helper function to its ``return``."""

    def __init__(
        self, folder: SourceFolder, code: str, characters: bool, start: int, depth: int
    ) -> None:
        self._folder = folder
        self._code = code
        self._parser = _Parser(code, characters)
        self._start = start
        self._depth = depth + 1

    def _value(self, position: int, env: dict[str, Any]) -> tuple[Any, int]:
        node, end = self._parser.expression(position)
        return self._folder._eval(node, env, self._start, self._depth), end

    def _skip(self, position: int) -> int:
        while position < len(self._code) and self._code[position] in " \t\r\n;":
            position += 1
        return position

    def block(self, position: int, env: dict[str, Any], run: bool) -> tuple[Any, int]:
        """Statements of a ``{ ... }``; returns (returned value or None, end)."""
        position += 1
        while True:
            position = self._skip(position)
            if position >= len(self._code):
                raise Unknown
            if self._code[position] == "}":
                return None, position + 1
            found, position = self.statement(position, env)
            if found is not None:
                return found, position

    def statement(self, position: int, env: dict[str, Any]) -> tuple[Any, int]:
        code = self._code
        position = self._skip(position)
        if code[position] == "{":
            return self.block(position, env, True)
        if re.compile(r"return\b").match(code, position):
            return self._value(position + 6, env)
        each = _FOR_EACH.match(code, position)
        if each:
            return self._for_each(each, env)
        if _FOR.match(code, position):
            return self._for(_FOR.match(code, position).end(), env)  # type: ignore[union-attr]
        item = _INDEXED_SET.match(code, position)
        if item and isinstance(env.get(item.group("name")), list):
            index = _number(self._folder._eval(
                self._parser.parse(item.group("index")), env, self._start, self._depth))  # fmt: skip
            value, end = self._value(item.end(), env)
            changed = list(env[item.group("name")])
            changed[index] = (
                _number(changed[index]) ^ _number(value) if "^" in item["op"] else value
            )
            env[item.group("name")] = changed
            return None, end
        declared = _DECLARATION.match(code, position)
        if declared:
            value, end = self._value(declared.end(), env)
            name = declared.group("name")
            env[name] = _add(env[name], value) if declared.group("op") == "+=" else value
            return None, end
        owner = _IDENTIFIER.match(code, position)
        if owner and owner.group() in env:  # ``builder.append(x)``
            env[owner.group()], end = self._value(position, env)
            return None, end
        raise Unknown

    def _repeat(self, body: int, env: dict[str, Any]) -> tuple[Any, int]:
        return self.statement(body, env)

    def _for_each(self, m: re.Match[str], env: dict[str, Any]) -> tuple[Any, int]:
        items, position = self._value(m.end(), env)
        if m.group("name"):
            position = self._code.index(")", position) + 1
        if isinstance(items, int):
            raise Unknown
        characters = self._folder._character
        end = position
        for item in list(items):
            env[m.group("name") or m.group("go")] = (
                characters(item) if isinstance(items, str) else item
            )
            found, end = self._repeat(position, env)
            if found is not None:
                return found, end
        if end == position:
            raise Unknown  # an empty loop: its extent is not known
        return None, end

    def _for(self, position: int, env: dict[str, Any]) -> tuple[Any, int]:
        """``for (int i = 0; i < n; i++)``, counting up or down by a constant."""
        _, position = self.statement(position, env)
        condition = self._code.index(";", position) + 1
        step = self._code.index(";", condition) + 1
        m = re.compile(
            r"\s*+(?:(\w+)\s*+(\+\+|--)|(\+\+|--)\s*+(\w+)|(\w+)\s*+\+=\s*+(\d+))\s*+\)"
        ).match(self._code, step)
        if not m:
            raise Unknown
        name = m.group(1) or m.group(4) or m.group(5)
        change = int(m.group(6) or 1) * (-1 if "--" in m.group() else 1)
        end = m.end()
        for _ in range(_MAX_LENGTH):
            if not self._value(condition, env)[0]:
                break
            found, end = self._repeat(m.end(), env)
            if found is not None:
                return found, end
            env[name] = _number(env[name]) + change
        if end == m.end():
            raise Unknown
        return None, end


class _Parser:
    """Recursive-descent expression parser that works in place on the file."""

    def __init__(self, code: str, characters: bool) -> None:
        self._code = code
        self._characters = characters
        self._budget = 4000

    def parse(self, text: str) -> Node:
        return _Parser(text, self._characters).expression(0)[0]

    def _peek(self, position: int) -> re.Match[str] | None:
        self._budget -= 1
        if self._budget < 0:
            raise Unknown
        return _TOKEN.match(self._code, position)

    def _operator(self, position: int) -> tuple[str, int]:
        token = self._peek(position)
        return (token.group("op"), token.end()) if token and token.group("op") else ("", position)

    def _expect(self, position: int, op: str) -> int:
        found, end = self._operator(position)
        if found != op:
            raise Unknown
        return end

    def expression(self, position: int) -> tuple[Node, int]:
        function = re.compile(
            r"\s*+(?:\(\s*+((?:[\w$]+\s*+(?:,\s*+)?)*)\)|([\w$]+))\s*+(?:=>|->)\s*(?!\{)"
        ).match(self._code, position)
        if function:
            body, end = self.expression(function.end())
            names = re.findall(r"[\w$]+", function.group(1) or function.group(2) or "")
            return ("lambda", names, body), end
        node, position = self._binary(position, 1)
        op, end = self._operator(position)
        if op == "?":
            yes, end = self.expression(end)
            no, end = self.expression(self._expect(end, ":"))
            return ("ternary", node, yes, no), end
        return node, position

    def _binary(self, position: int, level: int) -> tuple[Node, int]:
        left, position = self._unary(position)
        while True:
            op, end = self._operator(position)
            rank = _PRECEDENCE.get(op, 0)
            if rank < level:
                return left, position
            right, position = self._binary(end, rank + 1)
            left = ("bin", op, left, right)

    def _unary(self, position: int) -> tuple[Node, int]:
        op, end = self._operator(position)
        if op in ("-", "~", "!", "+"):
            node, end = self._unary(end)
            return ("unary", op, node), end
        if op == "(":
            cast = _CAST.match(self._code, end - 1)
            if cast:
                node, end = self._unary(cast.end())
                return ("cast", cast.group(1), node), end
        return self._postfix(*self._primary(position))

    def _primary(self, position: int) -> tuple[Node, int]:
        token = self._peek(position)
        if token is None:
            raise Unknown
        end = token.end()
        if token.group("str"):
            return self._string(token.group("str")), end
        if token.group("num"):
            digits = token.group("num").replace("_", "")
            return ("lit", int(digits, 16 if digits[:2].lower() == "0x" else 10)), end
        op = token.group("op")
        if op == "(":
            node, end = self.expression(end)
            return node, self._expect(end, ")")
        if op in ("[", "{"):
            typed = _TYPED_ARRAY.match(self._code, position) if op == "[" else None
            if typed:  # Go: []byte{109, 100, 53}
                return self._items(typed.end(), "}")
            go = re.compile(r"\s*+\[\]\s*+(?:byte|rune)\s*+\(").match(self._code, position)
            if go:
                node, end = self.expression(go.end())
                return node, self._expect(end, ")")
            return self._items(end, "]" if op == "[" else "}")
        name = token.group("name")
        if name == "new":
            return self._new(end)
        if name and name not in _KEYWORDS:
            return ("name", name), end
        raise Unknown

    def _string(self, literal: str) -> Node:
        verbatim = literal[0] == "@"
        quote, body = literal.lstrip("@")[0], literal.lstrip("@")[1:-1]
        if quote == "`" and "${" in body:
            parts = re.split(r"\$\{([^{}]*)\}", body)
            nodes = [self.parse(p) if i % 2 else ("lit", unescape(p)) for i, p in enumerate(parts)]
            return ("template", nodes)
        text = body if verbatim else unescape(body)
        if quote == "'" and self._characters and len(text) == 1:
            return ("lit", Char(text))
        return ("lit", text)

    def _items(self, position: int, close: str) -> tuple[Node, int]:
        items: list[Node] = []
        while True:
            op, end = self._operator(position)
            if op == close:
                return ("array", items), end
            if op == "...":  # [..."md5"]
                inner, position = self.expression(end)
                items.append(inner)
                op, end = self._operator(position)
                if op == close and len(items) == 1:
                    return ("call", ("member", inner, "spread"), []), end
                raise Unknown
            item, position = self.expression(position)
            items.append(item)
            op, end = self._operator(position)
            if op == ",":
                position = end
            elif op != close:
                raise Unknown

    def _new(self, position: int) -> tuple[Node, int]:
        array = re.compile(r"\s*+(?:[\w.]+)?\s*+\[\s*+\w*\s*+\]\s*+\{").match(self._code, position)
        if array:  # new char[] {'M', 'D', '5'}; new[] {"a"}
            return self._items(array.end(), "}")
        sized = re.compile(r"\s*+[\w.]+\s*+\[(?!\s*+\])").match(self._code, position)
        if sized:
            size, end = self.expression(sized.end())
            return ("allocate", size), self._expect(end, "]")
        kind = _NEW.match(self._code, position)
        if not kind:
            raise Unknown
        op, end = self._operator(kind.end())
        if op == "(":
            args, end = self._items(end, ")")
            return ("new", kind.group(1), args[1]), end
        if op == "{":  # new List<string> {"m", "d"}
            return self._items(end, "}")
        raise Unknown

    def _postfix(self, node: Node, position: int) -> tuple[Node, int]:
        while True:
            op, end = self._operator(position)
            if op in (".", "?."):
                name = self._peek(end)
                if name is None or not name.group("name"):
                    raise Unknown
                node, position = ("member", node, name.group("name")), name.end()
            elif op == "(":
                args, position = self._items(end, ")")
                node = ("call", node, args[1])
            elif op == "[":
                index, end = self.expression(end)
                node, position = ("index", node, index), self._expect(end, "]")
            else:
                return node, position


def _parameters(text: str) -> list[str]:
    """Parameter names: ``int[] a, int k`` (Java), ``a: string`` (TS), ``a []byte`` (Go)."""
    names = []
    for part in text.split(","):
        head = part.split("=")[0]
        words = re.findall(r"[A-Za-z_$][\w$]*", head.split(":")[0])
        if not words:
            continue
        go = re.match(r"\s*+[a-z]\w*\s+(?:\[\]|\*)?(?:byte|rune|string|int|uint8)\s*$", head)
        names.append(words[0] if go and words[0] not in ("final", "const") else words[-1])
    return names


def unescape(text: str) -> str:
    def one(m: re.Match[str]) -> str:
        code = m.group(1) or m.group(2) or m.group(3)
        if code:
            return chr(int(code, 16)) if int(code, 16) < 0x110000 else ""
        return _ESCAPES.get(m.group(4), m.group(4))

    return _ESCAPE.sub(one, text) if "\\" in text else text


def _slice(args: list[Any]) -> slice:
    """``substring(1)`` is "from 1", unlike Python's ``slice(1)``."""
    return slice(args[0] if args else 0, args[1] if len(args) > 1 else None)


def _number(value: Any) -> int:
    if isinstance(value, int):
        return value
    if isinstance(value, Char) or (isinstance(value, str) and len(value) == 1):
        return ord(value)
    raise Unknown


def _add(left: Any, right: Any) -> Any:
    if isinstance(left, list) or isinstance(right, list):
        raise Unknown
    if isinstance(left, (int, Char)) and isinstance(right, (int, Char)):
        return _number(left) + _number(right)
    return str(left) + str(right)


def _arithmetic(op: str, left: int, right: int) -> int:
    if op in ("<<", ">>", ">>>"):
        if not 0 <= right <= 64:
            raise Unknown
        return left << right if op == "<<" else left >> right
    if op in ("/", "%"):
        return left // right if op == "/" else left % right
    results = {
        "-": left - right,
        "*": left * right,
        "^": left ^ right,
        "&": left & right,
        "|": left | right,
        "<": int(left < right),
        ">": int(left > right),
        "<=": int(left <= right),
        ">=": int(left >= right),
        "&&": int(bool(left and right)),
    }
    return results[op]


def _text(value: Any) -> str:
    """A string, or the string that a list of bytes or characters spells."""
    if isinstance(value, str):
        return str(value)
    if isinstance(value, list):
        return "".join(chr(v & 0xFFFF) if isinstance(v, int) else str(v) for v in value)
    raise Unknown


def _in_base(value: int, args: list[Any]) -> str:
    if not args or args[0] == 10:
        return str(value)
    if args[0] == 16:
        return format(value, "x")
    if args[0] == 36 and value >= 0:  # ``(29009).toString(36)``
        digits = ""
        while value:
            value, rest = divmod(value, 36)
            digits = "0123456789abcdefghijklmnopqrstuvwxyz"[rest] + digits
        return digits or "0"
    raise Unknown


def _bytes(value: Any) -> list[int]:
    return [_number(v) for v in value] if isinstance(value, list) else list(value.encode("utf-8"))


def _base64(value: Any) -> list[int]:
    text = _text(value).replace("-", "+").replace("_", "/")
    return list(base64.b64decode(text + "=" * (-len(text) % 4)))


def _dotted(node: Node) -> str:
    """``Base64.getDecoder().decode`` as ``Base64.getDecoder.decode``; "" if not a name path."""
    parts: list[str] = []
    while True:
        if node[0] == "member":
            parts.append(node[2])
            node = node[1]
        elif node[0] == "call" and not node[2]:
            node = node[1]
        elif node[0] == "name":
            parts.append(node[1])
            return ".".join(reversed(parts))
        else:
            return ""
