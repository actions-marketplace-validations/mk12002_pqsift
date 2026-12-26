"""The CERT-In profile, India's mandates and the facts they rest on."""

from __future__ import annotations

import json
from datetime import date

import pytest
from test_material import (
    EC_KEY,
    P384,
    RSA_KEY,
    RSA_SHA256,
    oid,
    pem,
    seq,
    spki,
    tlv,
)

from pqsift.cli import _MANDATES, main
from pqsift.core.certin import ELEMENTS, NOT_APPLICABLE, collect, coverage, render_markdown
from pqsift.core.config import load_key_records
from pqsift.core.deadlines import MANDATES
from pqsift.core.engine import scan
from pqsift.core.facts import classical_bits, functions, object_identifier
from pqsift.core.models import Confidence, CryptoAsset, Family
from pqsift.detectors.registry import all_detectors


def name(*parts: tuple[str, bytes, int]) -> bytes:
    return seq(*(tlv(0x31, seq(oid(kind), tlv(tag, value))) for kind, value, tag in parts))


def certificate(subject: bytes, issuer: bytes, key: bytes) -> str:
    algorithm = seq(oid(RSA_SHA256))
    validity = seq(tlv(0x17, b"250101000000Z"), tlv(0x18, b"20601231235959Z"))
    body = seq(
        tlv(0xA0, tlv(2, b"\x02")), tlv(2, b"\x01"), algorithm, issuer, validity, subject, key
    )
    return pem("CERTIFICATE", seq(body, algorithm, tlv(0x03, b"\x00" + b"\x09" * 64)))


CA = name(("2.5.4.6", b"IN", 0x13), ("2.5.4.3", "CA, प्रमाण".encode(), 0x0C))
SITE = name(("2.5.4.3", b"shop.example", 0x0C))


@pytest.fixture
def project(tmp_path):
    root = tmp_path / "app"
    (root / "keys").mkdir(parents=True)
    (root / "a.py").write_text(
        "import hashlib\n"
        "from cryptography.hazmat.primitives.asymmetric import rsa\n"
        "rsa.generate_private_key(public_exponent=65537, key_size=3072)\n"
        "hashlib.sha256(b'')\n"
        "hashlib.sha256(b'')\n"
    )
    (root / "site.crt").write_text(certificate(SITE, CA, spki(EC_KEY, curve=P384)))
    (root / "keys" / "sign.pem").write_text(pem("PUBLIC KEY", spki(RSA_KEY, 2048)))
    (root / "nginx.conf").write_text("ssl_protocols TLSv1.3;\n")
    return root


def run(root):
    cbom = scan(root, all_detectors())
    cbom.key_records, _ = load_key_records(root)
    return cbom


def only(cbom, kind):
    return [a for a in collect(cbom) if a.kind == kind]


def test_the_guideline_has_thirty_elements():
    assert {k: len(v) for k, v in ELEMENTS.items()} == {
        "Algorithms": 8,
        "Keys": 7,
        "Protocols": 5,
        "Certificates": 10,
    }
    assert len(coverage([])) == 30


def test_certificate_is_one_asset_with_all_ten_elements(project):
    # The scan gives two findings for it: its key and its issuer's.
    (cert,) = only(run(project), "Certificates")
    assert cert.missing() == []
    assert cert.values["Subject Name"] == "CN=shop.example"
    assert cert.values["Issuer Name"] == "C=IN, CN=CA\\, प्रमाण"
    assert cert.values["Not Valid Before"] == "2025-01-01"
    assert cert.values["Not Valid After"] == "2060-12-31"
    assert cert.values["Signature Algorithm Reference"] == f"SHA256withRSA ({RSA_SHA256})"
    assert cert.values["Subject Public Key Reference"] == "ECDSA P-384"


def test_equal_algorithms_are_one_asset(project):
    algorithms = {a.values["Name"]: a for a in only(run(project), "Algorithms")}
    assert algorithms["SHA-256"].places == ["a.py:4", "a.py:5"]
    rsa = algorithms["RSA-3072"].values
    assert (rsa["Classical security level"], rsa["OID"]) == ("128 bits", RSA_KEY)
    assert rsa["Mode"] == NOT_APPLICABLE


def test_key_facts_come_from_the_owner_only(project):
    (key,) = only(run(project), "Keys")
    assert key.missing() == ["state", "Creation Date", "Activation Date"]
    assert key.values["id"] == "keys/sign.pem:1"
    (project / "pqsift.toml").write_text(
        '[[key]]\npath = "keys/*"\nid = "kms-7"\nstate = "active"\n'
        'created = 2026-01-10\nactivated = "2026-02-01"\n'
    )
    (key,) = only(run(project), "Keys")
    assert key.missing() == []
    assert (key.values["id"], key.values["Creation Date"]) == ("kms-7", "2026-01-10")


def test_bad_key_entries_are_reported_and_ignored(tmp_path):
    (tmp_path / "pqsift.toml").write_text(
        '[[key]]\nid = "x"\n[[key]]\npath = "a"\nstate = "fine"\ncreated = "soon"\n'
    )
    (record,), warnings = load_key_records(tmp_path)
    assert (record.path, record.state, record.created) == ("a", None, None)
    assert len(warnings) == 3
    assert load_key_records(tmp_path / "none") == ([], [])
    (tmp_path / "pqsift.toml").write_text("key = 3\n")
    assert load_key_records(tmp_path) == ([], ["pqsift.toml: [[key]] entry 1 has no path; ignored"])


def test_report_and_cbom_from_the_command_line(project, tmp_path, capsys):
    out = tmp_path / "out"
    args = ["scan", str(project), "--profile", "cert-in", "--format", "md", "--out", str(out)]
    assert main(args) == 0
    assert "CERT-In minimum elements:" in capsys.readouterr().out
    assert sorted(p.name for p in out.iterdir()) == ["cbom.json", "cert-in.md", "summary.md"]
    text = (out / "cert-in.md").read_text(encoding="utf-8")
    assert "Table 9" in text and "not a certificate of compliance" in text
    assert "**Keys, Activation Date** (1)" in text and "| **missing** |" in text
    components = json.loads((out / "cbom.json").read_text(encoding="utf-8"))["components"]
    crypto = [c["cryptoProperties"] for c in components]
    certs = [c["certificateProperties"] for c in crypto if c["assetType"] == "certificate"]
    assert certs[0] == {
        "subjectName": "CN=shop.example",
        "issuerName": "C=IN, CN=CA\\, प्रमाण",
        "notValidBefore": "2025-01-01T00:00:00Z",
        "notValidAfter": "2060-12-31T00:00:00Z",
        "certificateFormat": "X.509",
        "certificateExtension": "crt",
    }
    rsa = next(c for c in crypto if c.get("oid") == RSA_KEY)
    assert rsa["algorithmProperties"]["classicalSecurityLevel"] == 128
    assert "encrypt" in rsa["algorithmProperties"]["cryptoFunctions"]


def test_nothing_found_and_hostile_names(tmp_path):
    assert "0 of 30 filled" in render_markdown(run(tmp_path))
    evil = name(("2.5.4.3", b"a|b\n# x `c` <img src=x> [l](http://e)\x1b[31m", 0x0C))
    (tmp_path / "a.crt").write_text(certificate(evil, evil, spki(RSA_KEY, 2048)))
    text = render_markdown(run(tmp_path))
    row = next(line for line in text.splitlines() if "2060-12-31" in line)
    assert "\x1b" not in text and "\n# x" not in text
    assert "<img" not in row.replace("\\<", "") and "\\|b" in row and "\\[l\\]" in row


def asset(algorithm, **facts):
    return CryptoAsset(algorithm, "a.py", 1, "", Confidence.HIGH, **facts)


@pytest.mark.parametrize(
    ("item", "bits", "identifier"),
    [
        (asset("RSA", key_size=2048, digest="SHA-256"), 112, RSA_SHA256),
        (asset("RSA", key_size=512), None, RSA_KEY),
        (asset("RSA"), None, RSA_KEY),
        (asset("AES-256", mode="GCM"), 256, "2.16.840.1.101.3.4.1.46"),
        (asset("AES-128", mode="cbc"), 128, "2.16.840.1.101.3.4.1.2"),
        (asset("AES-256"), 256, None),
        (asset("AES"), None, None),
        (asset("HMAC", digest="SHA-256"), None, "1.2.840.113549.2.9"),
        (asset("HMAC"), None, None),
        (asset("MD5"), None, "1.2.840.113549.2.5"),
        (asset("ML-KEM", parameter_set="ML-KEM-768"), 192, "2.16.840.1.101.3.4.4.2"),
        (asset("ECDSA", curve="P-384", digest="SHA-384"), 192, "1.2.840.10045.4.3.3"),
    ],
)
def test_strength_and_identifier(item, bits, identifier):
    assert (classical_bits(item), object_identifier(item)) == (bits, identifier)


def test_functions():
    assert functions(asset("ML-KEM"), Family.KEY_EXCHANGE)[1:] == ("encapsulate", "decapsulate")
    assert "tag" in functions(asset("AES-256", mode="GCM"), Family.SYMMETRIC_CIPHER)
    assert "tag" not in functions(asset("AES-256", mode="CBC"), Family.SYMMETRIC_CIPHER)
    assert functions(asset("X"), None) == ()


def test_india_mandates(project, tmp_path):
    assert set(_MANDATES) == set(MANDATES)
    assert MANDATES["india-cii"].signatures == date(2029, 12, 31)
    assert MANDATES["india"].key_establishment == date(2033, 12, 31)
    args = ["scan", str(project), "--mandate", "india-cii", "--out", str(tmp_path / "o")]
    assert main([*args, "--as-of", "2029-12-31"]) == 0
    assert main([*args, "--as-of", "2030-01-01"]) == 1
