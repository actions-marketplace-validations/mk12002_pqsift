"""The shared name parser and the language-light source reader."""

from __future__ import annotations

import pytest

from lattice.core.models import Family
from lattice.detectors.source import Source
from lattice.rules.names import parse


@pytest.mark.parametrize(
    "text,algorithm,details",
    [
        ("aes-256-gcm", "AES-256", {"mode": "GCM"}),
        ("AES/ECB/PKCS5Padding", "AES", {"mode": "ECB"}),
        ("RS256", "RSA", {"family": Family.SIGNATURE, "digest": "SHA-256"}),
        ("HS256", "HMAC", {"digest": "SHA-256"}),
        ("ML-KEM-768", "ML-KEM", {"parameter_set": "ML-KEM-768"}),
        ("mlkem768x25519-sha256", "X25519MLKEM768", {}),
        ("secp384r1", "ECDSA", {"curve": "P-384"}),
        ("ECDHE-RSA-AES128-GCM-SHA256", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", {}),
    ],
)
def test_parse_reads_names_and_details(text, algorithm, details):
    first = parse(text)[0]
    assert first.algorithm == algorithm
    for key, value in details.items():
        assert getattr(first, key) == value


@pytest.mark.parametrize("text", ["", "hello", "describe", "design", "region", "us-east-1", "1.2"])
def test_parse_rejects_ordinary_words(text):
    assert parse(text) == []


def test_comments_are_blanked_but_strings_and_offsets_survive():
    src = Source('a = "// not a comment"; // md5\n/* sha1\n */ b = 1;\n')
    assert "not a comment" in src.code
    assert "md5" not in src.code and "sha1" not in src.code
    assert src.line_of(src.code.index("b = 1")) == 3


def test_arguments_span_lines_and_nesting():
    code = 'f(\n  g(1, 2),\n  "x,y",\n  [3, 4]\n)'
    assert Source(code).arguments(1) == ["g(1, 2)", '"x,y"', "[3, 4]"]


@pytest.mark.parametrize(
    "code,expression,expected",
    [
        ('const ALG = "md5";', "ALG", ["md5"]),
        ('Map.of("region", "eu", "digest", "SHA-1")', 'CFG.get("digest")', ["SHA-1"]),
        ('const M = "ecb";', "`aes-128-${M}`", ["aes-128-ecb"]),
        ('String MODE = "CBC";', '"AES/" + MODE + "/NoPadding"', ["AES/CBC/NoPadding"]),
        ("#define BITS 1024\n", "BITS", [1024]),
        ("", "unknownName", []),
    ],
)
def test_resolution(code, expression, expected):
    assert Source(code).resolve(expression) == expected


def test_parameter_resolves_to_what_callers_pass():
    code = 'byte[] h(String a) { return D.getInstance(a); }\nvoid m() { h("MD5"); }'
    assert Source(code).resolve("a", code.index("getInstance")) == ["MD5"]
