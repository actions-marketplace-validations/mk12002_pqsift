"""Minimal, defensive DER reading for public X.509 material.

Total by construction: malformed input returns None or an empty list, never an
exception. Used only on certificates, requests, parameters and public keys.
"""

from __future__ import annotations


def read_tlv(data: bytes, offset: int) -> tuple[int, bytes, int] | None:
    """Read one DER TLV; returns (tag, value, next_offset) or None on any problem."""
    if offset + 2 > len(data):
        return None
    tag = data[offset]
    length_byte = data[offset + 1]
    offset += 2
    if length_byte < 0x80:
        length = length_byte
    else:
        n = length_byte & 0x7F
        if n == 0 or n > 4 or offset + n > len(data):
            return None
        length = int.from_bytes(data[offset : offset + n], "big")
        offset += n
    if offset + length > len(data):
        return None
    return tag, data[offset : offset + length], offset + length


def decode_oid(value: bytes) -> str | None:
    """Dotted form of an OBJECT IDENTIFIER value, or None."""
    if not value:
        return None
    parts = [min(value[0] // 40, 2)]
    parts.append(value[0] - 40 * parts[0])
    acc = 0
    for byte in value[1:]:
        acc = (acc << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(acc)
            acc = 0
    if value[-1] & 0x80:  # truncated multi-byte component
        return None
    return ".".join(str(p) for p in parts)


def children(data: bytes) -> list[tuple[int, bytes, bytes]]:
    """(tag, value, whole encoding) of each TLV in ``data``; stops at any problem."""
    found: list[tuple[int, bytes, bytes]] = []
    offset = 0
    while offset < len(data) and len(found) < 64:
        tlv = read_tlv(data, offset)
        if tlv is None:
            break
        found.append((tlv[0], tlv[1], data[offset : tlv[2]]))
        offset = tlv[2]
    return found


def looks_like_certificate(raw: bytes) -> bool:
    """True for Certificate ::= SEQ{SEQ{[0] version, ...}, SEQ, BIT STRING}.

    Deliberately strict: no private-key encoding has this shape, so a DER
    private key is never mistaken for public material.
    """
    if raw[:1] != b"\x30":
        return False
    outer = children(raw)
    if len(outer) != 1:
        return False
    parts = children(outer[0][1])
    return [p[0] for p in parts] == [0x30, 0x30, 0x03] and parts[0][1][:1] == b"\xa0"
