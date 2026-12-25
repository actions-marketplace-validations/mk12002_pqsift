"""Python that this interpreter cannot parse: Python 2, and files with an error in them."""

from __future__ import annotations

import ast
import time
from pathlib import PurePath

import pytest

from pqsift.core.models import Confidence
from pqsift.detectors import python_repair
from pqsift.detectors.python_det import PythonDetector


def _detect(source: str):
    detector = PythonDetector()
    return list(detector.detect(PurePath("a.py"), source)), detector.problems


_KEYGEN = "from Crypto.PublicKey import RSA\n"


@pytest.mark.parametrize(
    "line",
    [
        'print "x"',
        'print "x", 3',
        'print "a (b)" % 3,',
        'print >>log, "x"\nprint "y"',
        "if x: print x",
        "raise ValueError, 'bad'",
        "exec code",
        "exec code in scope",
        "mode = 0777",
        "n = 10L + 0xFFL",
        "s = ur'x'",
        "ok = a <> b",
        "s = `x`",
        "try:\n    pass\nexcept (A, B), e:\n    pass",
        "if a:\n        b = 1\n\tc = 2",
    ],
)
def test_python_2_is_read_in_full(line):
    source = f"{_KEYGEN}{line}\nkey = RSA.generate(1024)\n"
    with pytest.raises(SyntaxError):
        ast.parse(source)
    found, problems = _detect(source)
    assert problems == []
    assert [(a.algorithm, a.key_size, a.line_number) for a in found if a.key_size] == [
        ("RSA", 1024, source.count("\n"))
    ]


@pytest.mark.parametrize(
    "broken",
    ["def broken(:", "def broken(:\n    a = 1", "x = = 3", "foo(((", "} else {", "'''", "?"],
)
def test_the_rest_of_a_broken_file_is_read_and_the_gap_is_reported(broken):
    found, problems = _detect(f"{_KEYGEN}key = RSA.generate(1024)\n{broken}\n")
    assert any(a.algorithm == "RSA" for a in found)
    assert len(problems) == 1 and problems[0].startswith("not valid Python")


def test_a_line_left_out_is_still_searched_for_names():
    found, problems = _detect("import os\nx = = hashlib.md5(b'')\n")
    assert [(a.algorithm, a.line_number) for a in found] == [("MD5", 2)]
    assert all(a.confidence is Confidence.LOW for a in found)
    assert problems == ["not valid Python: line 2 not read"]


def test_valid_python_is_not_touched():
    assert _detect(f"{_KEYGEN}print('x')\nkey = RSA.generate(1024)\n")[1] == []


@pytest.mark.parametrize("fragment", [":", "\n", " ", "print ", "a:", "`", "0", "(", "x = = 1\n"])
def test_repair_is_bounded(fragment):
    start = time.perf_counter()
    python_repair.parse("print 'x'\n" + fragment * (200_000 // len(fragment)) + "\n?\n")
    assert time.perf_counter() - start < 8
