"""Infrastructure files, lockfiles, QKD interfaces and cross-file constants."""

from __future__ import annotations

from pathlib import PurePosixPath

import pytest

from pqsift.core.engine import scan
from pqsift.core.models import Family, Priority
from pqsift.detectors.dependency_det import DependencyDetector
from pqsift.detectors.infra_det import InfraDetector
from pqsift.detectors.qkd_det import QkdDetector
from pqsift.detectors.registry import all_detectors


def _infra(name: str, text: str):
    detector = InfraDetector()
    assert detector.applies_to(PurePosixPath(name)), name
    return {a.algorithm: a for a in detector.detect(PurePosixPath(name), text)}


def test_kubernetes_ingress_tls_settings():
    got = _infra(
        "ing.yaml", 'data:\n  ssl-protocols: "TLSv1 TLSv1.3"\n  ssl-ciphers: "AES128-SHA"\n'
    )
    assert set(got) == {"TLS-1.0", "TLS-1.3", "TLS_RSA_WITH_AES_128_CBC_SHA"}


def test_yaml_lists_belong_to_their_key():
    got = _infra("tls.yaml", "tls:\n  curvePreferences:\n    - X25519MLKEM768\n    - X25519\n")
    assert got["X25519MLKEM768"].line_number == 3
    assert got["ECDH"].curve == "X25519" and got["ECDH"].usage_family == Family.KEY_EXCHANGE


def test_terraform_key_size_comes_from_the_same_block():
    text = (
        'resource "tls_private_key" "a" {\n  algorithm = "RSA"\n  rsa_bits = 1024\n}\n'
        'resource "tls_private_key" "b" {\n  algorithm = "ECDSA"\n  ecdsa_curve = "P384"\n}\n'
    )
    got = _infra("main.tf", text)
    assert got["RSA"].key_size == 1024
    assert got["ECDSA"].curve == "P-384" and got["ECDSA"].key_size is None


def test_cloud_kms_and_load_balancer_policies():
    assert _infra("kms.tf", '  customer_master_key_spec = "RSA_2048"\n')["RSA"].key_size == 2048
    got = _infra("lb.tf", '  ssl_policy = "ELBSecurityPolicy-2016-08"\n')
    assert {"TLS-1.0", "TLS-1.1"} <= set(got)


def test_ssh_and_ipsec():
    got = _infra("sshd_config", "KexAlgorithms mlkem768x25519-sha256,diffie-hellman-group1-sha1\n")
    assert got["DH"].key_size == 1024
    assert "X25519MLKEM768" in got
    got = _infra("ipsec.conf", "conn a\n  ike=3des-sha1-modp1024!\n")
    assert {"3DES", "DH", "HMAC"} <= set(got)


def test_commands_in_scripts_and_dockerfiles():
    got = _infra("Dockerfile", "RUN openssl req -x509 \\\n  -newkey rsa:1024 -sha1 -nodes\n")
    assert got["RSA"].key_size == 1024 and got["RSA"].usage_family == Family.SIGNATURE
    assert "SHA-1" in got
    assert _infra("k.sh", "ssh-keygen -t ecdsa -b 384\n")["ECDSA"].curve == "P-384"
    assert _infra("k.sh", "keytool -genkeypair -keyalg RSA -keysize 2048\n")["RSA"].key_size == 2048
    assert _infra("k.sh", "openssl dhparam -out dh.pem 1024\n")["DH"].key_size == 1024


@pytest.mark.parametrize(
    "name,text",
    [
        ("a.yaml", "# ssl-ciphers: RC4-SHA\n"),
        ("a.yaml", "description: we removed md5 and RC4 last year\n"),
        ("a.yaml", "digest: sha256:" + "ab" * 32 + "\n"),
        ("a.conf", "ssl_ciphers !RC4:!MD5;\n"),
        ("java.security", "jdk.tls.disabledAlgorithms=SSLv3, RC4, DES\n"),
        ("bom.json", '{"bomFormat": "CycloneDX",\n"hashes": [{\n"alg": "MD5"}]}\n'),
        ("a.json", '{"name": "rsa", "title": "AES"}\n'),
    ],
)
def test_things_that_are_not_configuration(name, text):
    assert _infra(name, text) == {}


def test_generated_and_own_files_are_skipped():
    for name in ("package-lock.json", "pqsift.toml", "Cargo.lock", "cbom.json"):
        assert not InfraDetector().applies_to(PurePosixPath(name))


@pytest.mark.parametrize(
    "name,text,expected",
    [
        ("package-lock.json", '{\n  "packages": {\n    "node_modules/elliptic": {\n', "elliptic"),
        ("yarn.lock", '"node-forge@^1.0.0":\n  version "1.3.1"\n', "node-forge"),
        ("poetry.lock", '[[package]]\nname = "cryptography"\n', "cryptography"),
        ("Cargo.lock", '[[package]]\nname = "ring"\n', "ring"),
        ("Gemfile.lock", "GEM\n  specs:\n    bcrypt (3.1.20)\n", "bcrypt"),
        ("composer.json", '{"require": {\n  "firebase/php-jwt": "^6.0"\n}}\n', "firebase/php-jwt"),
        (
            "app.csproj",
            '<PackageReference Include="BouncyCastle.Cryptography" Version="2" />\n',
            "bouncycastle.cryptography",
        ),
    ],
)
def test_lockfiles(name, text, expected):
    detector, path = DependencyDetector(), PurePosixPath(name)
    assert detector.applies_to(path)
    assert [a.algorithm for a in detector.detect(path, text)] == [expected]


def test_qkd_interface_is_inventoried_not_praised(tmp_path):
    (tmp_path / "kme.py").write_text(
        'url = f"https://{KME}/api/v1/keys/{peer}/enc_keys"\n'
        'other = "/api/v1/keys/list"\n# /api/v1/keys/x/dec_keys\n',
        encoding="utf-8",
    )
    cbom = scan(tmp_path, [QkdDetector()])
    assert [(f.asset.algorithm, f.asset.line_number) for f in cbom.findings] == [("QKD", 1)]
    assert cbom.findings[0].assessment.priority == Priority.NONE
    assert "does not by itself meet" in cbom.findings[0].assessment.justification


def test_constants_from_another_file(tmp_path):
    (tmp_path / "settings.py").write_text('DIGEST_NAME = "md5"\nMIXED = "sha1"\n', encoding="utf-8")
    (tmp_path / "other.py").write_text('MIXED = "sha256"\n', encoding="utf-8")
    (tmp_path / "app.py").write_text(
        "import hashlib, settings\nhashlib.new(settings.DIGEST_NAME)\nhashlib.new(settings.MIXED)\n",
        encoding="utf-8",
    )
    found = [
        (f.asset.algorithm, f.asset.line_number) for f in scan(tmp_path, all_detectors()).findings
    ]
    assert found == [("MD5", 2)]  # an ambiguous constant is left alone


def test_build_output_is_scanned_unless_told_otherwise(tmp_path):
    (tmp_path / "dist").mkdir()
    (tmp_path / "dist" / "a.js").write_text("crypto.createHash('md5')\n", encoding="utf-8")
    assert len(scan(tmp_path, all_detectors()).findings) == 1
    assert scan(tmp_path, all_detectors(), include_build_output=False).findings == []
