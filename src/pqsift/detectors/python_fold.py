"""Constant folding for Python: what a string expression is, without running it.

Algorithm names are sometimes assembled (``"".join(["m", "d", "5"])``,
``base64.b64decode("bWQ1")``, ``chr(109) + "d5"``). This module works out the
value of such expressions from the syntax tree. It is not an interpreter for
the scanned program: it knows a fixed list of pure text operations, implements
each of them itself, and stops after a fixed number of steps. Anything else,
including every import, attribute and file or network call, is "unknown".
"""

from __future__ import annotations

import ast
import base64
import binascii
import codecs
import operator
from collections.abc import Callable, Iterable
from typing import Any

#: steps per file, and the longest string or list that is kept
_MAX_STEPS = 50_000
_MAX_LENGTH = 1024
_MAX_INT = 1 << 64
_MAX_DEPTH = 24


class Unknown(Exception):
    """The expression does not have a value that can be read from the source."""


_BINARY: dict[type[ast.operator], Callable[[Any, Any], Any]] = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.BitXor: operator.xor,
    ast.BitAnd: operator.and_,
    ast.BitOr: operator.or_,
    ast.RShift: operator.rshift,
    ast.FloorDiv: operator.floordiv,
}
_TEXT_METHODS = frozenset(
    {
        "lower", "upper", "strip", "lstrip", "rstrip", "title", "capitalize", "swapcase",
        "replace", "split", "removeprefix", "removesuffix", "hex",
    }
)  # fmt: skip
_CODECS = frozenset(
    {"utf-8", "utf8", "ascii", "latin-1", "latin1", "rot13", "rot_13", "hex", "base64", "utf-16-le"}
)
_DECODERS: dict[str, Callable[[Any], Any]] = {
    "base64.b64decode": base64.b64decode,
    "base64.urlsafe_b64decode": base64.urlsafe_b64decode,
    "base64.standard_b64decode": base64.b64decode,
    "base64.b32decode": base64.b32decode,
    "base64.b16decode": base64.b16decode,
    "binascii.unhexlify": binascii.unhexlify,
    "binascii.a2b_hex": binascii.a2b_hex,
    "binascii.a2b_base64": binascii.a2b_base64,
}
_PLAIN = (str, bytes, int, list, tuple, dict)


class Folder:
    """Folds expressions of one file. ``dotted`` names functions through imports."""

    def __init__(self, dotted: Callable[[ast.expr], str]) -> None:
        self._dotted = dotted
        self._steps = 0
        self._assigned: dict[str, list[ast.expr | ast.AugAssign]] = {}
        self._functions: dict[str, ast.FunctionDef | None] = {}
        self._memo: dict[str, Any] = {}

    def collect(self, nodes: Iterable[ast.AST]) -> None:
        for node in nodes:
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    self._assign(target, node.value)
            elif isinstance(node, (ast.AnnAssign, ast.NamedExpr)) and node.value is not None:
                self._assign(node.target, node.value)
            elif isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name):
                self._assigned.setdefault(node.target.id, []).append(node)
            elif isinstance(node, ast.FunctionDef):
                # two functions of one name: neither is known
                self._functions[node.name] = None if node.name in self._functions else node

    def _assign(self, target: ast.expr, value: ast.expr) -> None:
        name = target.attr if isinstance(target, ast.Attribute) else getattr(target, "id", None)
        if name:
            self._assigned.setdefault(name, []).append(value)
        elif isinstance(target, (ast.Tuple, ast.List)):
            same = isinstance(value, (ast.Tuple, ast.List)) and len(value.elts) == len(target.elts)
            for i, item in enumerate(target.elts):
                if isinstance(value, (ast.Tuple, ast.List)) and same:
                    self._assign(item, value.elts[i])
                else:
                    index = ast.Subscript(value=value, slice=ast.Constant(value=i), ctx=ast.Load())
                    self._assign(item, index)

    def is_built_up(self, name: str) -> bool:
        """Whether ``name += ...`` occurs, so that its first value is not its value."""
        return any(isinstance(n, ast.AugAssign) for n in self._assigned.get(name, []))

    def value(self, node: ast.expr) -> str | int | None:
        """The text or number an expression is, or None."""
        try:
            found = self._fold(node, {}, 0)
            if isinstance(found, (bytes, bytearray)):
                found = found.decode("ascii")
        except (Unknown, ValueError, TypeError, LookupError, ArithmeticError, RecursionError):
            return None
        except AttributeError:  # e.g. a text method on a number
            return None
        return found if isinstance(found, (str, int)) and not isinstance(found, bool) else None

    # -- expressions ---------------------------------------------------------

    def _fold(self, node: ast.expr | None, env: dict[str, Any], depth: int) -> Any:
        self._steps += 1
        if node is None or self._steps > _MAX_STEPS or depth > _MAX_DEPTH:
            raise Unknown
        handler = getattr(self, f"_fold_{type(node).__name__.lower()}", None)
        if handler is None:
            raise Unknown
        found = handler(node, env, depth + 1)
        if not isinstance(found, _PLAIN):
            raise Unknown
        if isinstance(found, int):
            if abs(found) > _MAX_INT:
                raise Unknown
        elif len(found) > _MAX_LENGTH:
            raise Unknown
        return found

    def _fold_constant(self, node: ast.Constant, _env: dict[str, Any], _depth: int) -> Any:
        return node.value

    def _fold_name(self, node: ast.Name, env: dict[str, Any], depth: int) -> Any:
        return env[node.id] if node.id in env else self._variable(node.id, depth)

    def _fold_attribute(self, node: ast.Attribute, _env: dict[str, Any], depth: int) -> Any:
        return self._variable(node.attr, depth)

    def _variable(self, name: str, depth: int) -> Any:
        """A name with one assignment, perhaps followed by ``name += ...``."""
        if name in self._memo:
            if self._memo[name] is None:
                raise Unknown
            return self._memo[name]
        self._memo[name] = None  # also stops a definition that refers to itself
        steps = sorted(self._assigned.get(name, []), key=lambda n: getattr(n, "lineno", 0))
        if not steps or isinstance(steps[0], ast.AugAssign):
            raise Unknown
        found = self._fold(steps[0], {}, depth)
        for step in steps[1:]:
            if not isinstance(step, ast.AugAssign) or not isinstance(step.op, ast.Add):
                raise Unknown
            found = found + self._fold(step.value, {}, depth)
            if not isinstance(found, int) and len(found) > _MAX_LENGTH:
                raise Unknown
        self._memo[name] = found
        return found

    def _fold_joinedstr(self, node: ast.JoinedStr, env: dict[str, Any], depth: int) -> str:
        return "".join(str(self._fold(part, env, depth)) for part in node.values)

    def _fold_formattedvalue(self, node: ast.FormattedValue, env: dict[str, Any], d: int) -> Any:
        if node.format_spec is not None or node.conversion != -1:
            raise Unknown
        return self._fold(node.value, env, d)

    def _fold_binop(self, node: ast.BinOp, env: dict[str, Any], depth: int) -> Any:
        left, right = self._fold(node.left, env, depth), self._fold(node.right, env, depth)
        if isinstance(node.op, ast.Mod):
            if isinstance(left, str):
                self._check_format(left)
                return left % (tuple(right) if isinstance(right, (list, tuple)) else right)
            return left % right
        if isinstance(node.op, ast.Mult):
            if isinstance(left, int) and isinstance(right, int):
                return left * right
            count = left if isinstance(left, int) else right
            if not isinstance(count, int) or count > _MAX_LENGTH:
                raise Unknown
            return left * right
        if isinstance(node.op, ast.LShift):
            if not 0 <= right <= 64:
                raise Unknown
            return left << right
        function = _BINARY.get(type(node.op))
        if function is None:
            raise Unknown
        return function(left, right)

    @staticmethod
    def _check_format(text: str) -> None:
        """A width such as ``%999999999d`` would allocate that much memory."""
        digits = "".join(c if c.isdigit() or c == "*" else " " for c in text).split()
        if any("*" in d or len(d) > 3 for d in digits):
            raise Unknown

    def _fold_unaryop(self, node: ast.UnaryOp, env: dict[str, Any], depth: int) -> Any:
        if isinstance(node.op, ast.USub):
            return -self._fold(node.operand, env, depth)
        raise Unknown

    def _elements(self, nodes: list[ast.expr], env: dict[str, Any], depth: int) -> list[Any]:
        found: list[Any] = []
        for node in nodes[: _MAX_LENGTH + 1]:
            if isinstance(node, ast.Starred):
                found.extend(self._fold(node.value, env, depth))
            else:
                found.append(self._fold(node, env, depth))
        return found

    def _fold_list(self, node: ast.List, env: dict[str, Any], depth: int) -> list[Any]:
        return self._elements(node.elts, env, depth)

    def _fold_tuple(self, node: ast.Tuple, env: dict[str, Any], depth: int) -> list[Any]:
        return self._elements(node.elts, env, depth)

    def _fold_dict(self, node: ast.Dict, env: dict[str, Any], depth: int) -> dict[Any, Any]:
        if len(node.keys) > _MAX_LENGTH:
            raise Unknown
        return {
            self._fold(k, env, depth): self._fold(v, env, depth)
            for k, v in zip(node.keys, node.values, strict=True)
        }

    def _fold_subscript(self, node: ast.Subscript, env: dict[str, Any], depth: int) -> Any:
        if isinstance(node.value, ast.Dict) and not isinstance(node.slice, ast.Slice):
            # only the chosen entry has to be known
            wanted = self._fold(node.slice, env, depth)
            for key, item in zip(node.value.keys, node.value.values, strict=True):
                if isinstance(key, ast.Constant) and key.value == wanted:
                    return self._fold(item, env, depth)
        owner = self._fold(node.value, env, depth)
        if isinstance(node.slice, ast.Slice):
            parts = [
                self._fold(p, env, depth) if p is not None else None
                for p in (node.slice.lower, node.slice.upper, node.slice.step)
            ]
            return owner[slice(*parts)]
        return owner[self._fold(node.slice, env, depth)]

    def _fold_generatorexp(
        self, node: ast.GeneratorExp | ast.ListComp, env: dict[str, Any], depth: int
    ) -> list[Any]:
        if len(node.generators) != 1:
            raise Unknown
        loop = node.generators[0]
        found = []
        for item in self._sequence(self._fold(loop.iter, env, depth)):
            inner = dict(env)
            self._bind(loop.target, item, inner)
            if all(self._test(condition, inner, depth) for condition in loop.ifs):
                found.append(self._fold(node.elt, inner, depth))
        return found

    _fold_listcomp = _fold_generatorexp

    @staticmethod
    def _sequence(found: Any) -> Any:
        if isinstance(found, int):
            raise Unknown
        return found

    @staticmethod
    def _bind(target: ast.expr, value: Any, env: dict[str, Any]) -> None:
        if isinstance(target, ast.Name):
            env[target.id] = value
        elif isinstance(target, (ast.Tuple, ast.List)) and len(target.elts) == len(value):
            for part, item in zip(target.elts, value, strict=True):
                Folder._bind(part, item, env)
        else:
            raise Unknown

    def _test(self, node: ast.expr, env: dict[str, Any], depth: int) -> bool:
        if isinstance(node, ast.Compare) and len(node.ops) == 1:
            left = self._fold(node.left, env, depth)
            right = self._fold(node.comparators[0], env, depth)
            if isinstance(node.ops[0], ast.Eq):
                return bool(left == right)
            if isinstance(node.ops[0], ast.NotEq):
                return bool(left != right)
            if isinstance(node.ops[0], ast.In):
                return left in right
            if isinstance(node.ops[0], ast.NotIn):
                return left not in right
        return bool(self._fold(node, env, depth))

    def _fold_ifexp(self, node: ast.IfExp, env: dict[str, Any], depth: int) -> Any:
        chosen = node.body if self._test(node.test, env, depth) else node.orelse
        return self._fold(chosen, env, depth)

    # -- calls ---------------------------------------------------------------

    def _fold_call(self, node: ast.Call, env: dict[str, Any], depth: int) -> Any:
        dotted = self._dotted(node.func)
        if dotted in _DECODERS:
            return _DECODERS[dotted](self._fold(node.args[0], env, depth))
        if dotted == "codecs.decode":
            return self._decode(*self._elements(node.args, env, depth)[:2])
        if dotted in ("bytes.fromhex", "bytearray.fromhex"):
            return bytes.fromhex(self._fold(node.args[0], env, depth))
        if isinstance(node.func, ast.Name):
            return self._builtin(node.func.id, node, env, depth)
        if not isinstance(node.func, ast.Attribute):
            raise Unknown
        if node.func.attr in self._functions and isinstance(node.func.value, ast.Name):
            return self._local(node.func.attr, node, env, depth)
        return self._method(node, node.func, env, depth)

    def _method(self, node: ast.Call, func: ast.Attribute, env: dict[str, Any], depth: int) -> Any:
        method = func.attr
        owner = self._fold(func.value, env, depth)
        args = self._elements(node.args, env, depth)
        if method == "join" and isinstance(owner, (str, bytes)):
            if sum(len(part) for part in args[0]) > _MAX_LENGTH or len(owner) > 16:
                raise Unknown
            return owner.join(args[0])
        if method == "decode" and isinstance(owner, bytes):
            return self._decode(owner, *args[:1])
        if method == "encode" and isinstance(owner, str):
            return owner.encode(args[0] if args and args[0] in _CODECS else "utf-8")
        if method == "format" and isinstance(owner, str):
            names = {k.arg: self._fold(k.value, env, depth) for k in node.keywords if k.arg}
            return self._format(owner, args, names)
        if method == "get" and isinstance(owner, dict):
            return owner[args[0]] if args[0] in owner else args[1]
        if method in _TEXT_METHODS and isinstance(owner, (str, bytes)):
            if method == "replace" and (not args[0] or len(args[1]) > 16):
                raise Unknown
            return getattr(owner, method)(*args)
        raise Unknown

    @staticmethod
    def _format(text: str, args: list[Any], names: dict[str, Any]) -> str:
        """``str.format`` with bare fields only: no attributes, items or widths."""
        out, rest, position = "", text, 0
        while "{" in rest:
            head, rest = rest.split("{", 1)
            field, rest = rest.split("}", 1)
            if field == "":
                value, position = args[position], position + 1
            elif field.isdigit():
                value = args[int(field)]
            else:
                value = names[field]
            out += head + str(value)
            if len(out) > _MAX_LENGTH:
                raise Unknown
        return out + rest

    @staticmethod
    def _decode(data: Any, encoding: Any = "utf-8") -> Any:
        if encoding not in _CODECS:
            raise Unknown
        return codecs.decode(data, encoding)

    def _builtin(self, name: str, node: ast.Call, env: dict[str, Any], depth: int) -> Any:
        if name in self._functions:
            return self._local(name, node, env, depth)
        if name == "map" and len(node.args) == 2:
            items = self._sequence(self._fold(node.args[1], env, depth))
            return [self._apply(node.args[0], item, env, depth) for item in items]
        args = self._elements(node.args, env, depth)
        first: Any = args[0] if args else ""
        if name == "chr":
            return chr(first)
        if name == "ord":
            return ord(first)
        if name == "str":
            return str(first) if isinstance(first, (str, int)) else self._decode(first, *args[1:2])
        if name == "int" and isinstance(first, (str, int)):
            return int(str(first), args[1]) if len(args) > 1 else int(first)
        if name in ("bytes", "bytearray") and isinstance(first, (list, str, bytes)):
            return first.encode("utf-8") if isinstance(first, str) else bytes(first)
        if name in ("list", "tuple", "iter"):
            return list(self._sequence(first))
        if name == "reversed":
            return list(self._sequence(first))[::-1]
        if name == "len":
            return len(first)
        if name == "range":
            numbers = range(*args)
            if len(numbers) > _MAX_LENGTH:
                raise Unknown
            return list(numbers)
        if name == "zip":
            return [list(pair) for pair in zip(*map(self._sequence, args), strict=False)]
        if name == "enumerate":
            return [[i, item] for i, item in enumerate(self._sequence(first))]
        if name == "sorted" and not node.keywords:
            return sorted(self._sequence(first))
        raise Unknown

    def _apply(self, function: ast.expr, item: Any, env: dict[str, Any], depth: int) -> Any:
        if isinstance(function, ast.Lambda) and len(function.args.args) == 1:
            return self._fold(function.body, {**env, function.args.args[0].arg: item}, depth)
        if isinstance(function, ast.Name):
            argument = ast.Name(id="\0item", ctx=ast.Load())
            call = ast.Call(func=function, args=[argument], keywords=[])
            return self._fold(call, {**env, "\0item": item}, depth)
        raise Unknown

    # -- local helper functions ------------------------------------------------

    def _local(self, name: str, node: ast.Call, env: dict[str, Any], depth: int) -> Any:
        """A small helper of this file, for example one that undoes a XOR."""
        function = self._functions.get(name)
        if function is None:
            raise Unknown
        parameters = [a.arg for a in function.args.posonlyargs + function.args.args]
        if parameters and parameters[0] in ("self", "cls"):
            parameters = parameters[1:]
        inner: dict[str, Any] = {}
        defaults = function.args.defaults
        for parameter, default in zip(reversed(parameters), reversed(defaults), strict=False):
            inner[parameter] = self._fold(default, {}, depth)
        inner.update(zip(parameters, self._elements(node.args, env, depth), strict=False))
        for keyword in node.keywords:
            if keyword.arg:
                inner[keyword.arg] = self._fold(keyword.value, env, depth)
        found = self._run(function.body, inner, depth)
        if found is None:
            raise Unknown
        return found

    def _run(self, body: list[ast.stmt], env: dict[str, Any], depth: int) -> Any:
        """Follow plain statements to the ``return``; anything else is unknown."""
        for statement in body:
            found = None
            if isinstance(statement, ast.Return):
                return self._fold(statement.value, env, depth)
            if isinstance(statement, ast.Assign) and len(statement.targets) == 1:
                self._bind(statement.targets[0], self._fold(statement.value, env, depth), env)
            elif isinstance(statement, ast.AugAssign) and isinstance(statement.target, ast.Name):
                joined = ast.BinOp(left=statement.target, op=statement.op, right=statement.value)
                env[statement.target.id] = self._fold(joined, env, depth)
            elif isinstance(statement, ast.For) and not statement.orelse:
                for item in list(self._sequence(self._fold(statement.iter, env, depth))):
                    self._bind(statement.target, item, env)
                    found = self._run(statement.body, env, depth)
                    if found is not None:
                        return found
            elif isinstance(statement, ast.If):
                test = self._test(statement.test, env, depth)
                found = self._run(statement.body if test else statement.orelse, env, depth)
            elif isinstance(statement, ast.Expr):
                self._expression(statement.value, env, depth)
            elif not isinstance(statement, (ast.Pass, ast.Import, ast.ImportFrom)):
                raise Unknown
            if found is not None:
                return found
        return None

    def _expression(self, node: ast.expr, env: dict[str, Any], depth: int) -> None:
        """A docstring, or ``parts.append(x)``."""
        if isinstance(node, ast.Constant):
            return
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.attr in ("append", "extend")
            and isinstance(env.get(node.func.value.id), list)
            and len(node.args) == 1
        ):
            item = self._fold(node.args[0], env, depth)
            added = [item] if node.func.attr == "append" else list(self._sequence(item))
            joined = env[node.func.value.id] + added
            if len(joined) > _MAX_LENGTH:
                raise Unknown
            env[node.func.value.id] = joined
            return
        raise Unknown
