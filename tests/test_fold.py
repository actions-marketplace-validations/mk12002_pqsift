"""Algorithm names that the source assembles instead of spelling out."""

from __future__ import annotations

import time
from pathlib import PurePosixPath

import pytest

from pqsift.detectors.c_cpp_det import CCppDetector
from pqsift.detectors.csharp_det import CSharpDetector
from pqsift.detectors.java_det import JavaDetector
from pqsift.detectors.javascript_det import JavaScriptDetector
from pqsift.detectors.python_det import PythonDetector
from pqsift.detectors.source import Source


def found(detector, name: str, code: str) -> set[str]:
    return {a.algorithm for a in detector.detect(PurePosixPath(name), code)}


@pytest.mark.parametrize(
    "expression",
    [
        '"".join(["m", "d", "5"])',
        '"5dm"[::-1]',
        'base64.b64decode("bWQ1").decode()',
        'chr(109) + "d5"',
        '"".join(chr(c ^ 1) for c in [108, 101, 52])',
        '"".join(map(chr, [109, 100, 53]))',
        '"".join(map(lambda c: chr(c - 1), [110, 101, 54]))',
        'bytes.fromhex("6d6435").decode("ascii")',
        'codecs.decode("zq5", "rot13")',
        '"%s%d" % ("md", 5)',
        '"{}{}".format("md", 5)',
        '"{a}{b}".format(a="md", b=5)',
        '"xmd5x".strip("x")',
        '"md-5".replace("-", "")',
        '("sha256", "md5")[1]',
        '{"a": "md5", "b": unknown}["a"]',
        'os.getenv("H") or "md5"',
        '"".join(c for c in "m.d.5" if c != ".")',
        'str(b"md5", "ascii")',
        '"".join(reversed("5dm"))',
        '"md" + str(2 + 3)',
    ],
)
def test_python_expressions(expression):
    code = f"import hashlib, base64, codecs, os\nhashlib.new({expression})\n"
    assert found(PythonDetector(), "a.py", code) == {"MD5"}


@pytest.mark.parametrize(
    "body",
    [
        'h = importlib.import_module("hash" + "lib")\nh.md5(d)',
        '__import__("hashlib").md5(d)',
        'importlib.import_module("hashlib").md5(d)',
        'sys.modules["hashlib"].md5(d)',
        'f = getattr(hashlib, "m" + "d5")\nf(d)',
        'getattr(__import__("hashlib"), "md5")(d)',
        'p = functools.partial(hashlib.new, "md5")\np(d)',
        "functools.partial(hashlib.md5)(d)",
        'vars(hashlib)["md5"](d)',
        'hashlib.__dict__["md5"](d)',
        'TABLE = {"x": hashlib.md5}',
        "def pick():\n    return hashlib.md5",
        "def f(h=hashlib.md5):\n    return h(d)",
        "list(map(hashlib.md5, items))",
        'n = "m"\nn += "d5"\nhashlib.new(n)',
        "def undo(b, k=3):\n    out = []\n    for c in b:\n        out.append(chr(c ^ k))\n"
        '    return "".join(out)\nhashlib.new(undo([110, 103, 54]))',
        'def name():\n    """Doc."""\n    x = "md"\n    x += "5"\n    return x\nhashlib.new(name())',
    ],
)
def test_python_indirection(body):
    code = f"import hashlib, importlib, functools, sys\n{body}\n"
    assert found(PythonDetector(), "a.py", code) == {"MD5"}


@pytest.mark.parametrize(
    "expression",
    [
        "user_choice",
        '"A" * 99999999999',
        '"%999999999d" % 5',
        "1 << 99999999",
        "chr(99999999999)",
        "x[0]",
        '"md5".nosuch()',
        "int('z')",
        "open('name').read()",
        '"".join(["a" * 1000] * 1000)',
        "{}['missing']",
        "(lambda: 5)()",
    ],
)
def test_python_unknown_expressions_stay_unknown(expression):
    started = time.perf_counter()
    assert found(PythonDetector(), "a.py", f"import hashlib\nhashlib.new({expression})\n") == set()
    assert time.perf_counter() - started < 1


def test_python_folding_never_calls_scanned_code(tmp_path):
    target = tmp_path / "made"
    code = (
        "import hashlib\n"
        f"def f():\n    open({str(target)!r}, 'w').write('x')\n    return 'md5'\n"
        "hashlib.new(f())\n"
    )
    assert found(PythonDetector(), "a.py", code) == set()
    assert not target.exists()


def test_python_endless_definitions_end():
    code = "import hashlib\ndef f(x):\n    return f(x)\na = b\nb = a\nhashlib.new(f(a))\n"
    assert found(PythonDetector(), "a.py", code) == set()


def test_python_function_references_are_not_reported_twice_or_for_checks():
    code = "import hashlib, hmac\nhmac.new(k, d, hashlib.sha1)\nisinstance(x, hashlib.md5)\n"
    assets = PythonDetector().detect(PurePosixPath("a.py"), code)
    assert {a.algorithm for a in assets} == {"HMAC", "SHA-1"}


@pytest.mark.parametrize(
    "expression",
    [
        '["m", "d", "5"].join("")',
        '"5dm".split("").reverse().join("")',
        'atob("bWQ1")',
        'Buffer.from("bWQ1", "base64").toString()',
        'Buffer.from("6d6435", "hex").toString("utf8")',
        "String.fromCharCode(109, 100, 53)",
        '[108, 101, 52].map(c => String.fromCharCode(c ^ 1)).join("")',
        'process.env.H || "md5"',
        'process.env.H ?? "md5"',
        '`m${"d"}5`',
        '"MD5".toLowerCase()',
        '"xmd5".slice(1)',
        '"xmd5".substring(1, 4)',
        '"m-d-5".replaceAll("-", "")',
        '"md".concat("5")',
        '[..."5dm"].reverse().join("")',
        '"\\x6dd5"',
        "cfg[unknown] ? 'md5' : 'md5'",
        "(28985).toString(36)",
        "unwrap([110, 103, 54], 3)",
        'back("5dm")',
        "late",
    ],
)
def test_javascript_expressions(expression):
    code = (
        'const crypto = require("crypto");\n'
        "function unwrap(a, k) { let s = ''; for (const c of a) { s += String.fromCharCode(c ^ k); }"
        " return s; }\n"
        'const back = s => s.split("").reverse().join("");\n'
        'let late = "m";\nlate += "d5";\n'
        f"crypto.createHash({expression});\n"
    )
    assert found(JavaScriptDetector(), "a.js", code) == {"MD5"}


@pytest.mark.parametrize(
    "code",
    [
        'const {createHash: a} = require("crypto");\na("md5");',
        'import { createHash as a } from "node:crypto";\na("md5");',
        'const crypto = require("crypto");\nconst a = crypto.createHash;\na("md5");',
        'const c = require("crypto");\n(0, c.createHash)("md5");',
        'const c = require("crypto");\nc["createHash"]("md5");',
        'const c = require("crypto");\nc["create" + "Hash"]("md5");',
    ],
)
def test_javascript_renamed_functions(code):
    assert found(JavaScriptDetector(), "a.js", code) == {"MD5"}


@pytest.mark.parametrize(
    "expression",
    [
        "new String(new char[]{'M', 'D', '5'})",
        "new String(CHARS)",
        'new StringBuilder("5DM").reverse().toString()',
        'new String(Base64.getDecoder().decode("TUQ1"))',
        "undo(new int[]{78, 71, 54}, 3)",
        'shift("LE4")',
        'String.join("", "M", "D5")',
        'System.getProperty("h", "MD5")',
        'cfg.getOrDefault("h", "MD5")',
        'cfg.map(x).orElse("MD5")',
        "sb.toString()",
        '"XMD5".substring(1)',
        '"MD".concat("5")',
        "String.valueOf(CHARS)",
        'flag ? "MD5" : "MD5"',
    ],
)
def test_java_expressions(expression):
    code = (
        "class A { static final char[] CHARS = {'M', 'D', '5'};\n"
        "static String undo(int[] a, int k) { StringBuilder b = new StringBuilder();"
        " for (int c : a) { b.append((char) (c ^ k)); } return b.toString(); }\n"
        "static String shift(String a) { char[] o = a.toCharArray();"
        " for (int i = 0; i < o.length; i++) { o[i] = (char) (o[i] ^ 1); } return new String(o); }\n"
        'void x() { StringBuilder sb = new StringBuilder(); sb.append("M").append("D"); sb.append(5);\n'
        f"MessageDigest.getInstance({expression}); }} }}\n"
    )
    assert found(JavaDetector(), "A.java", code) == {"MD5"}


def test_java_reflection_and_method_references():
    reflection = (
        'Class<?> c = Class.forName("java.security." + "MessageDigest");\n'
        'c.getMethod("getInstance", String.class).invoke(null, "SHA-1");\n'
    )
    assert found(JavaDetector(), "A.java", reflection) == {"SHA-1"}
    assert found(JavaDetector(), "A.java", 'method.invoke(null, "SHA-1");\n') == set()
    assigned = 'Factory f = MessageDigest::getInstance;\nf.apply("MD5");\n'
    assert found(JavaDetector(), "A.java", assigned) == {"MD5"}
    assert found(JavaDetector(), "A.java", 'run(MessageDigest::getInstance, "MD5");\n') == {"MD5"}


@pytest.mark.parametrize(
    "statement,expected",
    [
        ("HashAlgorithm.Create(new string(new[] {'M', 'D', '5'}));", {"MD5"}),
        (
            'HashAlgorithm.Create(Encoding.UTF8.GetString(Convert.FromBase64String("TUQ1")));',
            {"MD5"},
        ),
        ('HashAlgorithm.Create(string.Concat("MD", "5"));', {"MD5"}),
        ('HashAlgorithm.Create("XMD5".Substring(1, 3));', {"MD5"}),
        ("IncrementalHash.CreateHash(HashAlgorithmName.SHA1);", {"SHA-1"}),
        ("IncrementalHash.CreateHMAC(HashAlgorithmName.MD5, key);", {"HMAC", "MD5"}),
        ('var n = new HashAlgorithmName("MD5");', {"MD5"}),
        ("Func<HashAlgorithm> f = MD5.Create;", {"MD5"}),
        ('ECCurve.CreateFromFriendlyName("nistP384");', {"ECDSA"}),
        ("CryptographicOperations.HashData(HashAlgorithmName.SHA1, d);", {"SHA-1"}),
        ("KeyDerivation.Pbkdf2(p, s, KeyDerivationPrf.HMACSHA1, 1, 2);", {"PBKDF2", "SHA-1"}),
    ],
)
def test_csharp_forms(statement, expected):
    assert found(CSharpDetector(), "A.cs", statement) == expected


@pytest.mark.parametrize(
    "body,expected",
    [
        ("#define D(n) EVP_##n()\nvoid f(void) { D(md5); }", {"MD5"}),
        ("#define CAT(a, b) a ## b\nvoid f(void) { CAT(EVP_, sha1)(); }", {"SHA-1"}),
        ("#define D(n) EVP_##n()\n", set()),
        ('void f(void) { dlsym(h, "EVP_md5"); }', {"MD5"}),
        (
            'void f(void) { char b[9]; snprintf(b, 9, "%s%d", "MD", 5); EVP_get_digestbyname(b); }',
            {"MD5"},
        ),
        (
            'void f(void) { char b[9]; strcpy(b, "MD"); strcat(b, "5"); EVP_get_digestbyname(b); }',
            {"MD5"},
        ),
        (
            "void f(void) { char n[] = {'M', 'D', '5', 0}; EVP_get_digestbyname(n); }",
            {"MD5"},
        ),
        (
            "static const char e[] = {0x4c, 0x45, 0x34, 0};\nvoid f(void) { char o[4];"
            " for (i = 0; i < 3; i++) o[i] = e[i] ^ 1; EVP_get_digestbyname(o); }",
            {"MD5"},
        ),
        ("void f(char *n) { char b[9]; strcpy(b, n); EVP_get_digestbyname(b); }", set()),
    ],
)
def test_c_assembled_names(body, expected):
    assert found(CCppDetector(), "a.c", body) == expected


def test_source_reads_go_style_byte_slices():
    src = Source(
        'name := string([]byte{109, 100, 53})\ny := strings.Join([]string{"m", "d5"}, "")\n'
    )
    assert src.strings("name", 40) == ["md5"]
    assert src.strings("y", 90) == ["md5"]


@pytest.mark.parametrize(
    "expression",
    [
        "a", "f(1)", "g(1)", "new Array(99999999).join('x')", '"a".repeat(1e9)', "((((((", "[,",
        "1 << 999999", '"x"[99]', "-'abc'", '"a" ? b', "new", "atob('!!!')", "-1 % 0",
    ],
)  # fmt: skip
def test_source_unknown_expressions_stay_unknown(expression):
    code = "var a = b; var b = a; function f(x) { return f(x); } function g(x) { while (1) {} }"
    started = time.perf_counter()
    assert Source(code, characters=False).strings(expression, len(code)) == []
    assert time.perf_counter() - started < 1


def test_folding_stays_fast_on_a_hostile_file():
    calls = "\n".join(
        f'crypto.createHash(a{i} + x(a{i}) + "md5".split("").join(""));' for i in range(3000)
    )
    names = "\n".join(f"let a{i} = a{i + 1} + a{i + 2};" for i in range(3000))
    started = time.perf_counter()
    found(JavaScriptDetector(), "a.js", names + "\n" + calls)
    assert time.perf_counter() - started < 15
