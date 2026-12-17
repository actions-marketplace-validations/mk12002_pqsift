"""Compiled code: programs, class files, archives and Python bytecode."""

from __future__ import annotations

import io
import py_compile
import random
import time
import zipfile
from pathlib import Path, PurePosixPath

import pytest

from pqsift.core.engine import scan
from pqsift.core.models import Confidence
from pqsift.detectors import elf, jvm
from pqsift.detectors.binary_det import BinaryDetector
from pqsift.detectors.registry import all_detectors

SAMPLES = Path(__file__).parent / "compiled"


def detect(name: str, raw: bytes):
    return list(BinaryDetector().detect_binary(PurePosixPath(name), raw))


def facts(assets) -> set[tuple[object, ...]]:
    return {(a.algorithm, a.key_size or a.curve or a.mode) for a in assets}


def jar(entries: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in entries.items():
            archive.writestr(name, data)
    return buffer.getvalue()


JAVA_FACTS = {
    ("MD5", None),
    ("SHA-1", None),
    ("RSA", 1024),
    ("RSA", None),
    ("ECDSA", "P-384"),
    ("DES", "ECB"),
    ("AES-256", 256),
}


def test_elf_program_with_openssl_calls():
    assets = detect("app", (SAMPLES / "openssl_calls.elf").read_bytes())
    assert facts(assets) == {
        ("RSA", 1024),
        ("ECDSA", "P-384"),
        ("ECDH", "X25519"),
        ("MD5", None),
        ("AES-128", 128),
    }
    assert all(a.line_number == 1 and a.note for a in assets)


def test_elf_program_with_its_own_ciphers():
    assets = detect("app", (SAMPLES / "own_ciphers.elf").read_bytes())
    assert facts(assets) == {("AES", None), ("SHA-256", None)}


def test_a_program_that_only_prints_the_word_is_clean():
    assert detect("app", (SAMPLES / "clean.elf").read_bytes()) == []
    assert detect("app.exe", b"MZ" + b"\0" * 64 + b"MD5\0SHA1\0RSA\0d$H\0") == []


def test_class_file_reads_like_its_source():
    assert facts(detect("App.class", (SAMPLES / "App.class").read_bytes())) == JAVA_FACTS
    source = (SAMPLES / "App.java").read_text("utf-8")
    from pqsift.detectors.java_det import JavaDetector

    assert facts(JavaDetector().detect(PurePosixPath("App.java"), source)) == JAVA_FACTS


def test_jar_reports_each_use_once_and_names_the_class():
    data = (SAMPLES / "App.class").read_bytes()
    assets = detect("a.jar", jar({"x/App.class": data, "y/App.class": data, "readme.txt": b"md5"}))
    assert facts(assets) == JAVA_FACTS and len(assets) == len(JAVA_FACTS)
    assert all("x/App.class and 1 more" in a.note for a in assets)


def test_nested_jars_are_opened_one_level_deep():
    inner = jar({"App.class": (SAMPLES / "App.class").read_bytes()})
    assert facts(detect("a.war", jar({"WEB-INF/lib/i.jar": inner}))) == JAVA_FACTS
    twice = jar({"b.jar": jar({"c.jar": inner})})
    assert detect("a.jar", twice) == []


def test_go_program():
    plain = (
        b"\x7fELF"
        + b"\0" * 60
        + b"\xff Go buildinf:"
        + b"\0crypto/md5.New\0crypto/des.NewTripleDESCipher\0"
    )
    assert facts(detect("app", plain)) == {("MD5", None), ("3DES", None)}
    with_tls = plain + b"crypto/tls.Dial\0golang.org/x/crypto/blowfish.NewCipher\0"
    confidence = {a.algorithm: a.confidence for a in detect("app", with_tls)}
    assert confidence["MD5"] == Confidence.LOW and confidence["BLOWFISH"] != Confidence.LOW


def test_dotnet_assembly():
    names = b"\0System.Security.Cryptography\0MD5\0AesCryptoServiceProvider\0get_SHA1\0Desert\0"
    assert facts(detect("a.dll", b"MZ" + b"\0" * 64 + b"BSJB" + names)) == {
        ("MD5", None),
        ("AES", None),
        ("SHA-1", None),
    }
    assert detect("a.dll", b"MZ" + b"\0" * 64 + b"BSJB\0MD5\0Aes\0") == []


def test_windows_program_that_opens_algorithms_by_name():
    raw = (
        b"MZ"
        + b"\0" * 64
        + b"BCryptOpenAlgorithmProvider\0\0"
        + "SHA1\0".encode("utf-16-le")
        + b"\0\0"
    )
    assert facts(detect("a.exe", raw)) == {("SHA-1", None)}


def test_mach_o_symbols_have_an_underscore():
    raw = b"\xcf\xfa\xed\xfe" + b"\0" * 64 + b"\0_EVP_md5\0_SHA1\0_CC_SHA256\0"
    assert facts(detect("a.dylib", raw)) == {("MD5", None), ("SHA-1", None), ("SHA-256", None)}


def test_python_bytecode(tmp_path):
    source = tmp_path / "a.py"
    source.write_text(
        "import hashlib\n"
        "from cryptography.hazmat.primitives.asymmetric import rsa\n"
        "from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes\n"
        "def f(k, d):\n    hashlib.md5(d)\n    rsa.generate_private_key(65537, 1024)\n"
        "    return Cipher(algorithms.TripleDES(k), modes.ECB())\n",
        encoding="utf-8",
    )
    compiled = Path(str(py_compile.compile(str(source), str(tmp_path / "a.pyc"))))
    assert facts(detect("a.pyc", compiled.read_bytes())) == {
        ("MD5", None),
        ("RSA", 1024),
        ("3DES", "ECB"),
    }
    source.write_text("import json\ndef f(x): return json.dumps(x)\n", encoding="utf-8")
    py_compile.compile(str(source), str(tmp_path / "a.pyc"))
    assert detect("a.pyc", compiled.read_bytes()) == []


def test_text_files_are_left_to_the_other_detectors():
    assert list(BinaryDetector().detect(PurePosixPath("a.txt"), "md5")) == []
    assert detect("image.png", b"\x89PNG\0MD5\0EVP_md5\0") == []


def test_compiled_files_are_found_by_a_scan(tmp_path):
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin" / "app").write_bytes((SAMPLES / "openssl_calls.elf").read_bytes())
    padded = (SAMPLES / "own_ciphers.elf").read_bytes() + b"\0" * 1_500_000
    (tmp_path / "bin" / "large").write_bytes(padded)  # over the limit for text files
    findings = scan(tmp_path, all_detectors()).findings
    assert {f.asset.file_path for f in findings} == {"bin/app", "bin/large"}


@pytest.mark.parametrize("name", ["App.class", "openssl_calls.elf", "own_ciphers.elf"])
def test_damaged_files_never_raise(name):
    raw = (SAMPLES / name).read_bytes()
    rng = random.Random(7)
    for _ in range(150):
        damaged = bytearray(raw[: rng.randrange(8, len(raw))] if rng.random() < 0.5 else raw)
        for _ in range(rng.randrange(1, 12)):
            damaged[rng.randrange(len(damaged))] = rng.randrange(256)
        detect(name, bytes(damaged))
        detect("a.jar", jar({"A.class": bytes(damaged)}))
        elf.calls(bytes(damaged))


def test_damaged_archives_never_raise():
    raw = jar({"App.class": (SAMPLES / "App.class").read_bytes()})
    rng = random.Random(7)
    for _ in range(200):
        damaged = bytearray(raw)
        for _ in range(4):
            damaged[rng.randrange(len(damaged))] = rng.randrange(256)
        detect("a.jar", bytes(damaged))


def test_zip_bomb_is_bounded():
    bomb = jar({f"{i}.class": b"java/security/" + b"\0" * 17_000_000 for i in range(6)})
    started = time.perf_counter()
    assert detect("a.jar", bomb) == []
    assert time.perf_counter() - started < 10


def test_class_reader_rejects_other_files():
    for raw in (b"", b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbe" + b"\xff" * 40, b"MZ"):
        with pytest.raises(ValueError):
            jvm.statements(raw)
