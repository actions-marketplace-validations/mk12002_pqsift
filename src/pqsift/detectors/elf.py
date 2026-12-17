"""Constant arguments of library calls in x86-64 ELF programs.

``RSA_generate_key_ex(rsa, 1024, e, NULL)`` compiles to ``mov esi, 0x400``
followed by a call. This module resolves calls to imported functions (through
the PLT or directly through the GOT) and reads the constants that were put in
the argument registers just before. Nothing is executed or emulated.
"""

from __future__ import annotations

import bisect
import re
import struct

_MAX_CALLS = 200_000
_WINDOW = 64

#: ``mov r32, imm32`` -> argument position
_REGISTERS = {0xBF: 0, 0xBE: 1, 0xBA: 2, 0xB9: 3}
_JUMP = re.compile(rb"\xff\x25(....)", re.DOTALL)
_CALL = re.compile(rb"(?:\xe8|\xff\x15)(....)", re.DOTALL)


class _Section:
    __slots__ = ("address", "data", "entry", "kind", "link", "name", "offset")

    def __init__(self, raw: bytes, header: tuple[int, ...]) -> None:
        self.name, self.kind, _, self.address, self.offset, size, self.link, _, _, self.entry = (
            header
        )
        self.data = b"" if self.kind == 8 else raw[self.offset : self.offset + size]


def names(raw: bytes) -> set[str]:
    """Every symbol name of a 64-bit ELF file, as opposed to text it prints."""
    found: set[str] = set()
    try:
        if raw[:6] != b"\x7fELF\x02\x01":
            return found
        table = struct.unpack_from("<Q", raw, 40)[0]
        size, count = struct.unpack_from("<HH", raw, 58)
        headers = [
            struct.unpack_from("<IIQQQQIIQQ", raw, table + i * size)
            for i in range(min(count, 4096))
        ]
        for header in headers:
            if header[1] in (2, 11) and header[6] < len(headers):  # SYMTAB, DYNSYM
                _, _, _, _, offset, length, *_ = headers[header[6]]
                text = raw[offset : offset + length].decode("ascii", "replace")
                found.update(text.split("\0"))
    except (struct.error, IndexError):
        pass
    return found


def calls(raw: bytes) -> list[tuple[str, dict[int, int]]]:
    """(imported function, {argument position: constant}) for every call site."""
    try:
        return _calls(raw)
    except (struct.error, IndexError, ValueError):
        return []


def _calls(raw: bytes) -> list[tuple[str, dict[int, int]]]:
    if raw[:6] != b"\x7fELF\x02\x01" or struct.unpack_from("<H", raw, 18)[0] != 62:
        return []  # x86-64, little-endian only
    table = struct.unpack_from("<Q", raw, 40)[0]
    size, count = struct.unpack_from("<HH", raw, 58)
    sections = [
        _Section(raw, struct.unpack_from("<IIQQQQIIQQ", raw, table + i * size))
        for i in range(min(count, 4096))
    ]
    imported = _imports(sections)
    if not imported:
        return []
    code = [
        s for s in sections if s.kind == 1 and s.data and _is_code(raw, sections, s, table, size)
    ]
    stubs = {}
    for section in code:
        for m in _JUMP.finditer(section.data):
            target = section.address + m.end() + struct.unpack("<i", m.group(1))[0]
            if target in imported:
                stubs[section.address + m.start()] = imported[target]
    starts = sorted(stubs)
    found = []
    for section in code:
        for number, m in enumerate(_CALL.finditer(section.data)):
            if number > _MAX_CALLS:
                break
            target = section.address + m.end() + struct.unpack("<i", m.group(1))[0]
            if m.group()[0] == 0xFF:
                name = imported.get(target)
            else:
                # a stub starts up to 11 bytes before its jump (endbr64, bnd)
                i = bisect.bisect_left(starts, target)
                near = i < len(starts) and starts[i] - target <= 11
                name = stubs[starts[i]] if near else None
            if name:
                before = section.data[max(0, m.start() - _WINDOW) : m.start()]
                found.append((name, _constants(before)))
    return found


def _is_code(
    raw: bytes, sections: list[_Section], section: _Section, table: int, size: int
) -> bool:
    flags = struct.unpack_from("<Q", raw, table + sections.index(section) * size + 8)[0]
    return bool(flags & 4)


def _imports(sections: list[_Section]) -> dict[int, str]:
    """Address of a GOT slot -> name of the function it points to."""
    names = {}
    for section in sections:
        if section.kind != 4 or section.link >= len(sections):  # SHT_RELA
            continue
        symbols = sections[section.link]
        if symbols.link >= len(sections):
            continue
        strings = sections[symbols.link].data
        for position in range(0, len(section.data) - 23, 24):
            address, info = struct.unpack_from("<QQ", section.data, position)
            if info & 0xFFFFFFFF not in (6, 7):  # GLOB_DAT, JUMP_SLOT
                continue
            start = struct.unpack_from("<I", symbols.data, (info >> 32) * 24)[0]
            end = strings.find(b"\0", start)
            names[address] = strings[start:end].decode("ascii", "replace")
    return names


def _constants(before: bytes) -> dict[int, int]:
    """Constants moved into argument registers since the previous call.

    Reading x86 backwards is ambiguous, so only the last ``mov`` to each
    register counts, and only values in the range of a key size or an
    algorithm number: a false match inside another instruction is unlikely to
    look like one.
    """
    previous = max(before.rfind(b"\xe8"), before.rfind(b"\xff\x15"))
    if 0 <= previous <= len(before) - 5:
        before = before[previous + 5 :]
    found = {}
    for opcode, position in _REGISTERS.items():
        at = before.rfind(bytes([opcode]), 0, max(0, len(before) - 4))
        while at >= 0:
            value = struct.unpack_from("<I", before, at + 1)[0]
            if 0 < value <= 16384 and (at == 0 or before[at - 1] not in (0x41, 0x49)):
                found[position] = value
                break
            at = before.rfind(bytes([opcode]), 0, at)
    return found
