"""Cases reported while writing the learning guide for 0.5.0."""

from __future__ import annotations

from datetime import date
from pathlib import Path

import pytest

from pqsift.core.deadlines import MANDATES, due_text, overdue
from pqsift.core.engine import scan
from pqsift.core.models import CBOM, Finding, Priority
from pqsift.core.policy import FIPS140, PQC_KEX
from pqsift.detectors.registry import all_detectors
from pqsift.rules.algorithms import ALGORITHMS, PQ_CANDIDATE
from pqsift.rules.names import parse


def scan_text(tmp_path: Path, text: str, name: str = "a.py") -> CBOM:
    (tmp_path / name).write_text(text, encoding="utf-8")
    return scan(tmp_path, all_detectors())


def only(cbom: CBOM, algorithm: str) -> Finding:
    (finding,) = [f for f in cbom.findings if f.asset.algorithm == algorithm]
    return finding


TRIPLE_DES = "from Crypto.Cipher import DES3\nDES3.new(k, DES3.MODE_CBC)\n"
DSA = "from cryptography.hazmat.primitives.asymmetric import dsa\ndsa.generate_private_key(2048)\n"


@pytest.mark.parametrize(("source", "name"), [(TRIPLE_DES, "3DES"), (DSA, "DSA")])
def test_algorithms_nist_already_disallows_are_due_now(tmp_path, source, name):
    finding = only(scan_text(tmp_path, source), name)
    for mandate in MANDATES.values():
        assert due_text(finding, mandate) == "now"
        assert overdue([finding], mandate, date(2026, 12, 25)) == [finding]
    assert FIPS140.evaluate([finding])


def test_a_3des_cipher_suite_is_due_now(tmp_path):
    cbom = scan_text(tmp_path, "ssl_ciphers ECDHE-RSA-DES-CBC3-SHA;\n", "nginx.conf")
    assert [due_text(f, MANDATES["nist"]) for f in cbom.findings] == ["now", "now"]


@pytest.mark.parametrize(
    ("source", "file"),
    [
        ("import oqs\noqs.{call}('{name}')\n", "a.py"),
        ('void f(void) {{ {c}("{name}"); }}\n', "a.c"),
    ],
)
@pytest.mark.parametrize(
    ("name", "call", "algorithm", "priority"),
    [
        ("SIKEp434", "KeyEncapsulation", "SIKE", Priority.P0),
        ("SIDH-p751-compressed", "KeyEncapsulation", "SIKE", Priority.P0),
        ("Rainbow-I-Classic", "Signature", "RAINBOW", Priority.P0),
        ("Rainbow-III-Circumzenithal", "Signature", "RAINBOW", Priority.P0),
        ("GeMSS128", "Signature", "GEMSS", Priority.P0),
        ("BIKE-L1", "KeyEncapsulation", PQ_CANDIDATE, Priority.P3),
        ("MAYO-2", "Signature", PQ_CANDIDATE, Priority.P3),
        ("HQC-128", "KeyEncapsulation", "HQC", Priority.NONE),
        ("Classic-McEliece-348864", "KeyEncapsulation", "CLASSIC-MCELIECE", Priority.NONE),
        ("FrodoKEM-640-AES", "KeyEncapsulation", "FRODOKEM", Priority.NONE),
        ("ML-KEM-768", "KeyEncapsulation", "ML-KEM", Priority.NONE),
    ],
)
def test_every_name_given_to_liboqs_is_reported(
    tmp_path, source, file, name, call, algorithm, priority
):
    c = "OQS_SIG_new" if call == "Signature" else "OQS_KEM_new"
    cbom = scan_text(tmp_path, source.format(call=call, c=c, name=name), file)
    assert only(cbom, algorithm).assessment.priority == priority


def test_a_broken_candidate_fails_the_key_establishment_policy(tmp_path):
    cbom = scan_text(tmp_path, "import oqs\noqs.KeyEncapsulation('SIKEp434')\n")
    assert PQC_KEX.evaluate(cbom.findings)


def test_the_word_rainbow_alone_is_not_an_algorithm():
    assert parse("rainbow") == []


def test_the_score_never_stands_without_its_p0_count(tmp_path):
    lines = ["import hashlib", "hashlib.md5(b'')"] + ["hashlib.sha256(b'')"] * 9
    cbom = scan_text(tmp_path, "\n".join(lines))
    assert cbom.verdict == "44/100, 1 P0 finding open"


def test_an_elliptic_curve_key_without_a_purpose_says_so(tmp_path):
    key = (
        "from cryptography.hazmat.primitives.asymmetric import ec\n"
        "k = ec.generate_private_key(ec.SECP256R1())\n"
    )
    finding = only(scan_text(tmp_path, key), "ECDSA")
    assert "treat it as P0" in finding.assessment.justification
    signs = scan_text(tmp_path, "import paramiko\nparamiko.ECDSAKey.generate()\n")
    assert "treat it as P0" not in only(signs, "ECDSA").assessment.justification


def test_the_knowledge_base_does_not_name_the_tool():
    assert not [info.name for info in ALGORITHMS.values() if "pqsift" in info.notes]
