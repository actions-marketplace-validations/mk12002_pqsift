"""Minimal, defensive DER reading for public X.509 material.

Total by construction: malformed input returns None or an empty list, never an
exception. On private keys only the public label in front is read (see ``Peek``).
"""

from __future__ import annotations

import base64
import binascii
from collections.abc import Callable, Iterator
from dataclasses import dataclass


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


class Peek:
    """Reads the front of encoded data, decoding no more than it is asked for.

    A private-key file starts with a public label: which algorithm, which
    curve, how long. The secret comes after it. Text encodings are decoded in
    groups of four characters, so at most two bytes beyond the request are
    ever produced, and those are dropped at once.
    """

    def __init__(self, data: bytes | str | Callable[[int, int], str]) -> None:
        #: raw bytes, base64 text, or a function that fetches base64 characters
        self._data = data

    @classmethod
    def encoded_pem(cls, encoded: str, label_length: int) -> Peek:
        """PEM text that is itself base64-encoded, as in a Kubernetes secret."""
        outer = cls(encoded)

        def characters(start: int, end: int) -> str:
            # PEM bodies break lines after 64 characters.
            first = label_length + 1 + start + start // 64
            last = label_length + 1 + end + max(end - 1, 0) // 64
            return outer.take(first, last).decode("ascii", "replace").replace("\n", "")

        return cls(characters)

    def take(self, start: int, end: int) -> bytes:
        """Bytes ``start:end``, or fewer if the data ends or does not decode."""
        if end <= start or end - start > 8192:
            return b""
        if isinstance(self._data, bytes):
            return self._data[start:end]
        first = start // 3
        low, high = first * 4, -(-end // 3) * 4
        groups = self._data(low, high) if callable(self._data) else self._data[low:high]
        try:
            return base64.b64decode(groups, validate=True)[start - first * 3 : end - first * 3]
        except (binascii.Error, ValueError):
            return b""

    def header(self, offset: int) -> tuple[int, int, int] | None:
        """(tag, content start, content length) of the element at ``offset``."""
        head = self.take(offset, offset + 2)
        if len(head) < 2:
            return None
        tag, length, start = head[0], head[1], offset + 2
        if length >= 0x80:
            count = length & 0x7F
            size = self.take(start, start + count) if 0 < count <= 4 else b""
            if not size:
                return None
            length, start = int.from_bytes(size, "big"), start + count
        return tag, start, length


@dataclass(frozen=True)
class KeyLabel:
    """The public label of a private key: never anything about its value."""

    oid: str | None = None
    parameter_oid: str | None = None
    modulus_bits: int | None = None
    #: the AlgorithmIdentifier of the encryption protecting the key, if encrypted
    protection: bytes | None = None


def _modulus_bits(data: Peek, offset: int) -> int | None:
    """Size of an RSA modulus from the lengths in a PKCS#1 key at ``offset``."""
    outer = data.header(offset)
    version = data.header(outer[1]) if outer and outer[0] == 0x30 else None
    modulus = data.header(version[1] + version[2]) if version and version[0] == 0x02 else None
    if modulus is None or modulus[0] != 0x02 or not 64 <= modulus[2] <= 4097:
        return None
    return modulus[2] // 8 * 64  # ignores the sign byte in front


def private_key_label(data: Peek) -> KeyLabel | None:
    """Label of a PKCS#8, PKCS#1 or SEC1 private key; None if it is none of them."""
    outer = data.header(0)
    first = data.header(outer[1]) if outer and outer[0] == 0x30 else None
    if first is None:
        return None
    if first[0] == 0x30:  # EncryptedPrivateKeyInfo ::= SEQ{AlgorithmIdentifier, OCTET STRING}
        after = data.header(first[1] + first[2])
        if after is None or after[0] != 0x04:
            return None
        return KeyLabel(protection=data.take(first[1], first[1] + first[2]))
    if first[0] != 0x02 or first[2] != 1:
        return None
    second = data.header(first[1] + 1)
    if second is None:
        return None
    if second[0] == 0x02:
        bits = _modulus_bits(data, 0)
        return KeyLabel("1.2.840.113549.1.1.1", None, bits) if bits else None
    if second[0] == 0x04:  # SEC1: skip over the key, read the parameters behind it
        tail = data.take(second[1] + second[2], second[1] + second[2] + 32)
        fields = children(tail)
        curve = children(fields[0][1]) if fields and fields[0][0] == 0xA0 else []
        oid = decode_oid(curve[0][1]) if curve and curve[0][0] == 0x06 else None
        return KeyLabel("1.2.840.10045.2.1", oid)
    wrapped = data.header(second[1] + second[2])
    if second[0] != 0x30 or wrapped is None or wrapped[0] != 0x04:
        return None  # a PKCS#12 store starts alike, but has no octet string here
    parts = children(data.take(second[1], second[1] + second[2]))
    if not parts or parts[0][0] != 0x06:
        return None
    oid = decode_oid(parts[0][1])
    parameter = decode_oid(parts[1][1]) if len(parts) > 1 and parts[1][0] == 0x06 else None
    bits = None
    if oid == "1.2.840.113549.1.1.1":
        bits = _modulus_bits(data, wrapped[1])
    return KeyLabel(oid, parameter, bits)


def openssh_label(data: Peek) -> tuple[str, str, bytes] | None:
    """(cipher, key derivation, public key blob) from an OpenSSH private key."""
    magic = b"openssh-key-v1\x00"
    if data.take(0, len(magic)) != magic:
        return None
    offset, fields = len(magic), []
    for index in range(4):  # cipher, kdf, kdf options, then (after a count) the public key
        if index == 3:
            offset += 4
        length = int.from_bytes(data.take(offset, offset + 4), "big")
        value = data.take(offset + 4, offset + 4 + length)
        if len(value) != length:
            return None
        fields.append(value)
        offset += 4 + length
    return fields[0].decode("ascii", "replace"), fields[1].decode("ascii", "replace"), fields[3]


def walk_der(data: bytes, limit: int = 4000) -> Iterator[tuple[int, bytes, bytes]]:
    """Every element at any depth, looking inside octet strings that hold DER.

    Plain key bags are not entered: what follows their identifier is a key.
    """
    stack, seen = [(data, 0)], 0
    while stack and seen < limit:
        block, depth = stack.pop()
        inner = []
        items = children(block)
        for index, (tag, value, whole) in enumerate(items):
            seen += 1
            yield tag, value, whole
            if tag == 0x06 and decode_oid(value) == "1.2.840.113549.1.12.10.1.1":
                break
            nested = tag & 0x20 or (tag == 0x04 and value[:1] == b"\x30" and len(value) > 8)
            if nested and depth < 24 and index < 64:
                inner.append((value, depth + 1))
        stack.extend(reversed(inner))


def java_keystore_certificates(raw: bytes, limit: int = 200) -> list[bytes]:
    """Certificates in a JKS or JCEKS file. They are stored in the clear; keys are skipped."""
    if raw[:4] not in (b"\xfe\xed\xfe\xed", b"\xce\xce\xce\xce"):
        return []
    found: list[bytes] = []
    offset = 12

    def number(at: int) -> int:
        return int.from_bytes(raw[at : at + 4], "big")

    for _ in range(min(number(8), limit)):
        tag = number(offset)
        offset += 4
        offset += 2 + int.from_bytes(raw[offset : offset + 2], "big") + 8  # alias, date
        if tag == 1:
            offset += 4 + number(offset)
            count, offset = min(number(offset), limit), offset + 4
        elif tag == 2:
            count = 1
        else:
            break
        for _ in range(count):
            offset += 2 + int.from_bytes(raw[offset : offset + 2], "big")  # "X.509"
            length = number(offset)
            certificate = raw[offset + 4 : offset + 4 + length]
            offset += 4 + length
            if looks_like_certificate(certificate):
                found.append(certificate)
        if offset >= len(raw):
            break
    return found
