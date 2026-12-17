"""Algorithms implemented in the scanned source, recognized without any API."""

from __future__ import annotations

import time
from pathlib import PurePosixPath

import pytest

from pqsift.core.models import Confidence
from pqsift.detectors.primitives_det import PrimitivesDetector

MODP_1024 = (
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381FFFFFFFFFFFFFFFF"
)


def detect(name: str, code: str):
    return list(PrimitivesDetector().detect(PurePosixPath(name), code))


@pytest.mark.parametrize(
    "name,code,algorithm",
    [
        ("a.c", "s[] = {\n 0x63, 0x7C, 0x77, 0x7b,\n 0xf2, 0x6b, 0x6f, 0xc5, 0x30};", "AES"),
        ("a.py", "S = [99, 124, 119, 123, 242, 107, 111, 197]", "AES"),
        ("a.py", "S = bytes.fromhex('637c777bf26b6fc53001')", "AES"),
        ("a.c", r'char *s = "\x63\x7c\x77\x7b\xf2\x6b\x6f\xc5";', "AES"),
        ("a.js", "y = ((a << 1) ^ (a & 0x80 ? 0x1b : 0)) & 0xff; s = r ^ 0x63;", "AES"),
        ("a.c", "T0[] = {0xc66363a5U, 0xf87c7c84U};", "AES"),
        ("A.java", "int[] K = {-680876936, -389564586, 606105819};", "MD5"),
        ("a.go", "var t = []uint32{0xd76aa478, 0xe8c7b756}", "MD5"),
        ("a.c", "a = 0x5A827999; b = 0x6ED9EBA1; c = 0x8F1BBCDC; d = 0xCA62C1D6;", "SHA-1"),
        ("a.c", "a = 0x5A827999; b = 0x6ED9EBA1;", "MD4"),
        ("a.c", "a = 0x5A827999; b = 0xA953FD4E; c = 0x50A28BE6;", "RIPEMD-160"),
        ("a.rs", "const K: [u32; 2] = [0x71374491, 0xb5c0fbcfu32];", "SHA-256"),
        ("a.c", "K[] = {0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL};", "SHA-512"),
        ("a.go", "rc = []uint64{0x800000000000808A, 0x8000000080008000}", "SHA-3"),
        ("a.py", "C = b'expand 32-byte k'", "CHACHA20"),
        ("a.c", "x[0] = 0x61707865; x[1] = 0x3320646e;", "CHACHA20"),
        ("a.py", "    j = (j + S[i] + key[i % len(key)]) % 256", "RC4"),
        ("a.js", "j = (j + s[i] + key.charCodeAt(i % key.length)) % 256;", "RC4"),
        ("a.c", "j = (j + S[i] + key[i % len]) & 0xFF;", "RC4"),
        ("a.c", "j += S[i] + key[i % len];", "RC4"),
        ("a.c", "d = 0x9E3779B9; v0 += ((v1 << 4) + k0) ^ (v1 + sum) ^ ((v1 >> 5) + k1);", "TEA"),
        ("a.py", "IP = [58, 50, 42, 34, 26, 18, 10, 2, 60]", "DES"),
        ("a.py", "phi = (p - 1) * (q - 1)\nc = pow(m, e, n)", "RSA"),
        (
            "A.java",
            "phi = p.subtract(BigInteger.ONE).multiply(q.subtract(BigInteger.ONE)); m.modPow(e, n);",
            "RSA",
        ),
        ("a.py", "E = 65537\nc = pow(m, E, n)", "RSA"),
        ("a.py", "A = pow(g, a, p)", "DH"),
        ("a.py", "P = 2**255 - 19", "ECDH"),
        ("a.py", "# ed25519\nP = 2**255 - 19\nclass Ed25519: pass", "EDDSA"),
        ("a.py", "G = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0", "ECDSA"),
    ],
)
def test_recognized(name, code, algorithm):
    assets = detect(name, code)
    assert [a.algorithm for a in assets] == [algorithm]
    assert "own implementation" in assets[0].note


@pytest.mark.parametrize(
    "name,code",
    [
        ("a.c", "seed ^= h + 0x9e3779b9 + (seed << 6) + (seed >> 2);"),
        ("a.c", "x = 0x67452301;"),
        ("a.c", "x = 0xd76aa478;"),
        ("a.c", "/* 0xd76aa478, 0xe8c7b756 */ int x;"),
        ("a.py", "# S = [99, 124, 119, 123, 242, 107, 111, 197]"),
        ("a.py", "v = (n - 1) * (n - 1)\ny = pow(a, b, c)"),
        ("a.py", "y = pow(a, b, c); limit = 65537"),
        ("a.py", "i = (i + step) % 256"),
        ("a.py", "X = [1, 2, 3, 4, 5, 6, 7, 8]"),
        ("a.py", "n = 2**255"),
    ],
)
def test_coincidences_are_not_reported(name, code):
    assert detect(name, code) == []


def test_modp_prime_gives_its_size_also_over_several_lines():
    (asset,) = detect("a.py", f"P = 0x{MODP_1024}")
    assert (asset.algorithm, asset.key_size) == ("DH", 1024)
    lines = [MODP_1024[i : i + 48] for i in range(0, len(MODP_1024), 48)]
    split = "P = int(\n" + "\n".join(f'    "{line}"' for line in lines) + ", 16)"
    (asset,) = detect("a.py", split)
    assert (asset.key_size, asset.line_number) == (1024, 2)


def test_weak_signs_are_low_confidence():
    assert detect("a.py", "A = pow(g, a, p)")[0].confidence == Confidence.LOW
    assert detect("a.py", "c = pow(m, 65537, n)")[0].confidence == Confidence.LOW


def test_only_source_files():
    assert PrimitivesDetector().applies_to(PurePosixPath("a.zig"))
    assert not PrimitivesDetector().applies_to(PurePosixPath("a.md"))


@pytest.mark.parametrize(
    "chunk",
    [
        "99, ",
        "0x63, ",
        "pow(",
        "(p - 1) * (",
        "j = (j + S[i] + ",
        "f" * 30 + " ",
        "<< 1 ",
        "a.",
        "2 ",
    ],
)
def test_linear_time(chunk):
    started = time.perf_counter()
    detect("a.py", chunk * (400_000 // len(chunk)))
    assert time.perf_counter() - started < 6
