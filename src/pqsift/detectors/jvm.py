"""Reads a Java class file back into source-like statements.

Enough of the class format (JVMS chapters 4 and 6) to write each method call
with its constant arguments: ``KeyPairGenerator v1 =
KeyPairGenerator.getInstance("RSA");``. The Java detector then reads that text
like any other source, so compiled and uncompiled code follow the same rules.

This is not a decompiler: control flow is ignored and arithmetic is dropped.
Nothing is loaded or run. Any malformed structure raises ``ValueError``.
"""

from __future__ import annotations

import struct
from typing import Any

MAGIC = b"\xca\xfe\xba\xbe"
_MAX_TEXT = 300
_MAX_STATEMENTS = 20_000

#: number of operand bytes for each opcode that has any (JVMS 6.5)
_OPERANDS = {
    16: 1, 17: 2, 18: 1, 19: 2, 20: 2, **dict.fromkeys(range(21, 26), 1),
    **dict.fromkeys(range(54, 59), 1), 132: 2, **dict.fromkeys(range(153, 169), 2), 169: 1,
    **dict.fromkeys(range(178, 185), 2), 185: 4, 186: 4, 187: 2, 188: 1, 189: 2, 192: 2, 193: 2,
    197: 3, 198: 2, 199: 2, 200: 4, 201: 4,
}  # fmt: skip


class _Pool:
    """The constant pool: strings, names and references by index."""

    def __init__(self, data: bytes) -> None:
        self.entries: dict[int, tuple[int, Any]] = {}
        count = struct.unpack_from(">H", data, 8)[0]
        position, index = 10, 1
        while index < count:
            tag = data[position]
            position += 1
            if tag == 1:
                length = struct.unpack_from(">H", data, position)[0]
                raw = data[position + 2 : position + 2 + length]
                self.entries[index] = (tag, raw.decode("utf-8", "replace"))
                position += 2 + length
            elif tag in (3, 4):
                self.entries[index] = (tag, struct.unpack_from(">i", data, position)[0])
                position += 4
            elif tag in (5, 6):
                self.entries[index] = (tag, struct.unpack_from(">q", data, position)[0])
                position += 8
                index += 1  # these take two slots
            elif tag in (7, 8, 16, 19, 20):
                self.entries[index] = (tag, struct.unpack_from(">H", data, position)[0])
                position += 2
            elif tag in (9, 10, 11, 12, 17, 18):
                self.entries[index] = (tag, struct.unpack_from(">HH", data, position))
                position += 4
            elif tag == 15:
                self.entries[index] = (tag, struct.unpack_from(">BH", data, position))
                position += 3
            else:
                raise ValueError("not a class file")
            index += 1
        self.end = position

    def text(self, index: int) -> str:
        """The text behind a Utf8, String or Class entry."""
        tag, value = self.entries.get(index, (0, ""))
        if tag in (7, 8):
            tag, value = self.entries.get(value, (0, ""))
        return value if tag == 1 else ""

    def member(self, index: int) -> tuple[str, str, str]:
        """(class, name, descriptor) of a field or method reference."""
        tag, value = self.entries.get(index, (0, (0, 0)))
        if tag not in (9, 10, 11, 17, 18):
            raise ValueError("bad reference")
        _, pair = self.entries.get(value[1], (0, (0, 0)))
        owner = self.text(value[0]) if tag in (9, 10, 11) else ""
        return owner, self.text(pair[0]), self.text(pair[1])

    def literal(self, index: int) -> str:
        tag, value = self.entries.get(index, (0, ""))
        if tag == 8:
            return _quote(self.text(index))
        if tag == 7:
            return f"{_simple(self.text(index))}.class"
        return str(value) if tag in (3, 5) else "unknown"


def _quote(text: str) -> str:
    if len(text) > _MAX_TEXT or not text.isprintable():
        return '""'
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _simple(name: str) -> str:
    """``java/security/Signature$1`` -> ``Signature``, ``a/Jwts$SIG`` -> ``Jwts.SIG``."""
    return name.rsplit("/", 1)[-1].replace("$", ".")


def _count_arguments(descriptor: str) -> int:
    count, position = 0, 1
    while position < len(descriptor) and descriptor[position] != ")":
        while descriptor[position] == "[":
            position += 1
        if descriptor[position] == "L":
            position = descriptor.index(";", position)
        position += 1
        count += 1
    return count


def statements(data: bytes) -> list[str]:
    """Source-like statements for every method of a class file."""
    try:
        return _Reader(data).read()
    except (struct.error, IndexError, KeyError) as error:
        raise ValueError("not a class file") from error


class _Reader:
    def __init__(self, data: bytes) -> None:
        if data[:4] != MAGIC:
            raise ValueError("not a class file")
        self._data = data
        self._pool = _Pool(data)
        self._out: list[str] = []

    def read(self) -> list[str]:
        position = self._pool.end + 6  # access, this, super
        interfaces = self._short(position)
        position += 2 + 2 * interfaces
        for _ in range(self._short(position)):
            position = self._skip_member(position + 2) - 2  # fields
        position += 2
        for _ in range(self._short(position)):
            position = self._member(position + 2) - 2
            if len(self._out) > _MAX_STATEMENTS:
                break
        return self._out

    def _short(self, position: int) -> int:
        return int(struct.unpack_from(">H", self._data, position)[0])

    def _int(self, position: int) -> int:
        return int(struct.unpack_from(">i", self._data, position)[0])

    def _skip_member(self, position: int) -> int:
        attributes = self._short(position + 6)
        position += 8
        for _ in range(attributes):
            position += 6 + self._length(position)
        return position

    def _length(self, position: int) -> int:
        length = self._int(position + 2)
        if length < 0:
            raise ValueError("bad attribute")
        return length

    def _member(self, position: int) -> int:
        attributes = self._short(position + 6)
        position += 8
        for _ in range(attributes):
            length = self._length(position)
            if self._pool.text(self._short(position)) == "Code":
                start = position + 14
                size = self._int(position + 10)
                if size < 0:
                    raise ValueError("bad code length")
                self._out.append("void method() {")
                self._code(start, min(start + size, len(self._data)))
                self._out.append("}")
            position += 6 + length
        return position

    # -- bytecode -------------------------------------------------------------

    def _code(self, start: int, end: int) -> None:  # noqa: C901
        """Follow pushes, calls and stores; anything else leaves the stack alone."""
        data, pool = self._data, self._pool
        stack: list[str] = []
        position = start
        while position < end:
            op = data[position]
            at = position + 1
            if op == 1:
                stack.append("null")
            elif 2 <= op <= 8:  # iconst_m1 .. iconst_5
                stack.append(str(op - 3))
            elif op in (9, 10):
                stack.append(str(op - 9))
            elif op == 16:
                stack.append(str(struct.unpack_from(">b", data, at)[0]))
            elif op == 17:
                stack.append(str(struct.unpack_from(">h", data, at)[0]))
            elif op == 18:
                stack.append(pool.literal(data[at]))
            elif op in (19, 20):
                stack.append(pool.literal(self._short(at)))
            elif 21 <= op <= 25:
                stack.append(f"v{data[at]}")
            elif 26 <= op <= 45:
                stack.append(f"v{(op - 26) % 4}")
            elif 46 <= op <= 53:  # array element
                del stack[-2:]
                stack.append("unknown")
            elif 54 <= op <= 58:
                self._store(stack, data[at])
            elif 59 <= op <= 78:
                self._store(stack, (op - 59) % 4)
            elif 79 <= op <= 86:
                del stack[-3:]
            elif op in (87, 88):
                self._emit(stack.pop() if stack else "")
            elif op == 89 and stack:
                stack.append(stack[-1])
            elif 96 <= op <= 131 and op not in range(116, 120):  # binary arithmetic
                del stack[-2:]
                stack.append("unknown")
            elif op in (176, 172):
                self._emit(stack.pop() if stack else "")
            elif op in (177, 191, 167):
                stack.clear()
            elif op == 178:
                owner, name, _ = pool.member(self._short(at))
                stack.append(f"{_simple(owner)}.{name}")
            elif op == 179:
                owner, name, _ = pool.member(self._short(at))
                self._emit(f"{name} = {stack.pop() if stack else 'unknown'}")
            elif op == 180:
                _, name, _ = pool.member(self._short(at))
                del stack[-1:]
                stack.append(name)
            elif op == 181:
                _, name, _ = pool.member(self._short(at))
                value = stack.pop() if stack else "unknown"
                del stack[-1:]
                self._emit(f"{name} = {value}")
            elif op in (182, 183, 184, 185, 186):
                self._call(op, stack, self._short(at))
            elif op == 187:
                stack.append(f"new {_simple(pool.text(self._short(at)))}")
            elif op in (188, 189):
                del stack[-1:]
                stack.append("unknown")
            elif 153 <= op <= 166 or op in (170, 171, 198, 199):
                del stack[-1:]
            position = self._next(op, position, start)

    def _next(self, op: int, position: int, start: int) -> int:
        if op not in (170, 171, 196):
            return position + 1 + _OPERANDS.get(op, 0)
        if op == 196:  # wide
            return position + (6 if self._data[position + 1] == 132 else 4)
        base = position + 4 - (position - start) % 4
        if op == 170:
            low, high = self._int(base + 4), self._int(base + 8)
            entries = high - low + 1
            following = base + 12 + 4 * entries
        else:
            entries = self._int(base + 4)
            following = base + 8 + 8 * entries
        if entries < 0:
            raise ValueError("bad switch")
        return following

    def _store(self, stack: list[str], slot: int) -> None:
        value = stack.pop() if stack else "unknown"
        self._emit(f"Object v{slot} = {value}")

    def _emit(self, text: str) -> None:
        if "(" in text or " = " in text and '"' in text:
            self._out.append(text + ";")

    def _call(self, op: int, stack: list[str], index: int) -> None:
        owner, name, descriptor = self._pool.member(index)
        count = _count_arguments(descriptor)
        arguments = stack[len(stack) - count :] if count else []
        del stack[len(stack) - len(arguments) :]
        arguments = ["unknown"] * (count - len(arguments)) + arguments
        listed = ", ".join(arguments)
        if op in (184, 186):
            text = f"{_simple(owner)}.{name}({listed})" if owner else "unknown"
        else:
            receiver = stack.pop() if stack else "unknown"
            if name == "<init>":
                text = f"new {_simple(owner)}({listed})"
                if stack and stack[-1] == receiver:
                    stack[-1] = text[:_MAX_TEXT]  # the copy made by ``dup``
                    return
            else:
                text = f"{receiver}.{name}({listed})"
        text = text if len(text) <= _MAX_TEXT else "unknown"
        if descriptor.endswith(")V"):
            self._emit(text)
        else:
            stack.append(text)
            if len(stack) > 16:
                del stack[:-16]
