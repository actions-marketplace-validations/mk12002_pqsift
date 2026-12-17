"""Private keys: the public label is read, the secret never leaves the file.

Keys are built here with a recognizable filler where the secret would be, and
every report format is searched for it.
"""

from __future__ import annotations

import base64
import json
from pathlib import PurePosixPath

import pytest
from test_material import (
    EC_KEY,
    P384,
    RSA_KEY,
    RSA_SHA256,
    certificate,
    integer,
    oid,
    seq,
    spki,
    tlv,
)

from pqsift.core.der import Peek, private_key_label
from pqsift.core.engine import scan
from pqsift.detectors.config_det import ConfigDetector
from pqsift.detectors.registry import all_detectors
from pqsift.emitters import cbom_emitter, html_emitter, markdown_emitter, sarif_emitter

SECRET = b"SECRETSECRETSECRETSECRETSECRETSECRET"
X25519 = "1.3.101.110"


def pkcs8(algorithm: bytes, inner: bytes) -> bytes:
    return seq(tlv(2, b"\x00"), algorithm, tlv(4, inner))


def pem(der: bytes, label: str) -> str:
    body = base64.encodebytes(der).decode()
    return f"-----BEGIN {label}-----\n{body}-----END {label}-----\n"


RSA_INNER = seq(tlv(2, b"\x00"), integer(3072), tlv(2, b"\x01\x00\x01"), tlv(2, SECRET * 8))
KEYS = {
    "rsa-pkcs8": (
        pem(pkcs8(seq(oid(RSA_KEY), tlv(5)), RSA_INNER), "PRIVATE KEY"),
        "RSA",
        3072,
        None,
    ),
    "rsa-pkcs1": (pem(RSA_INNER, "RSA PRIVATE KEY"), "RSA", 3072, None),
    "ec-pkcs8": (
        pem(
            pkcs8(seq(oid(EC_KEY), oid(P384)), seq(tlv(2, b"\x01"), tlv(4, SECRET))), "PRIVATE KEY"
        ),
        "ECDSA",
        None,
        "P-384",
    ),
    "ec-sec1": (
        pem(seq(tlv(2, b"\x01"), tlv(4, SECRET), tlv(0xA0, oid(P384))), "EC PRIVATE KEY"),
        "ECDSA",
        None,
        "P-384",
    ),
    "x25519": (pem(pkcs8(seq(oid(X25519)), tlv(4, SECRET)), "PRIVATE KEY"), "ECDH", None, "X25519"),
}


@pytest.mark.parametrize("name", KEYS)
def test_label_is_read(name):
    text, algorithm, size, curve = KEYS[name]
    assets = [
        a for a in ConfigDetector().detect(PurePosixPath("k.pem"), text) if a.algorithm == algorithm
    ]
    assert [(a.key_size, a.curve) for a in assets] == [(size, curve)]


def test_secret_never_reaches_a_report(tmp_path):
    for name, (text, *_) in KEYS.items():
        (tmp_path / f"{name}.pem").write_text(text, encoding="utf-8")
        der = base64.b64decode("".join(text.splitlines()[1:-1]))
        (tmp_path / f"{name}.der").write_bytes(der)
        (tmp_path / f"{name}.js").write_text(f"const K = `{text}`;\n", encoding="utf-8")
        encoded = base64.b64encode(text.encode()).decode()
        secret = f"kind: Secret\ndata:\n  tls.key: {encoded}\n"
        (tmp_path / f"{name}.yaml").write_text(secret, encoding="utf-8")
    jwk = {"keys": [{"kty": "OKP", "crv": "X25519", "x": "abc", "d": SECRET.decode()}]}
    (tmp_path / "k.jwks").write_text(json.dumps(jwk, indent=1), encoding="utf-8")
    cbom = scan(tmp_path, all_detectors())
    files = {f.asset.file_path for f in cbom.findings}
    assert len(files) == 4 * len(KEYS) + 1
    emitters = (cbom_emitter, html_emitter, markdown_emitter, sarif_emitter)
    whole = "".join(emitter.emit(cbom) for emitter in emitters)
    for form in (SECRET, SECRET[3:], SECRET[1:], SECRET[2:]):
        assert base64.b64encode(form).decode()[:20].rstrip("=") not in whole
    assert "SECRETSECRET" not in whole and SECRET.hex() not in whole


def test_peek_hands_out_only_what_was_asked_for():
    asked: list[tuple[int, int]] = []

    def source(start: int, end: int) -> str:
        asked.append((start, end))
        return base64.b64encode(b"0123456789" * 10).decode()[start:end]

    assert Peek(source).take(0, 4) == b"0123"
    assert max(end for _, end in asked) <= 8  # two base64 groups: six bytes at most


def test_password_container_is_not_mistaken_for_a_key():
    pkcs12 = seq(tlv(2, b"\x03"), seq(oid("1.2.840.113549.1.7.1"), tlv(0xA0, tlv(4, b"x" * 40))))
    assert private_key_label(Peek(pkcs12)) is None


PBES2, PBKDF2 = "1.2.840.113549.1.5.13", "1.2.840.113549.1.5.12"
AES_256_CBC, HMAC_SHA256 = "2.16.840.1.101.3.4.1.42", "1.2.840.113549.2.9"


def found(name: str, data: bytes | str) -> dict[str, tuple[object, ...]]:
    detector, path = ConfigDetector(), PurePosixPath(name)
    text = isinstance(data, str)
    assets = detector.detect(path, data) if text else detector.detect_binary(path, data)
    return {a.algorithm: (a.key_size, a.curve or a.mode or a.digest, a.material) for a in assets}


def test_encrypted_key_names_what_protects_it():
    kdf = seq(oid(PBKDF2), seq(tlv(4, b"salt"), tlv(2, b"\x08\x00"), seq(oid(HMAC_SHA256), tlv(5))))
    scheme = seq(oid(PBES2), seq(kdf, seq(oid(AES_256_CBC), tlv(4, b"i" * 16))))
    assets = found("k.pem", pem(seq(scheme, tlv(4, SECRET * 4)), "ENCRYPTED PRIVATE KEY"))
    assert assets["AES-256"] == (256, "CBC", "key-protection")
    assert assets["PBKDF2"][1] == "SHA-256"


def test_old_encrypted_pem_header():
    text = (
        "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: DES-EDE3-CBC,00AA\n\n"
        + base64.encodebytes(SECRET * 4).decode()
        + "-----END RSA PRIVATE KEY-----\n"
    )
    assets = found("k.pem", text)
    assert assets["RSA"][0] is None and "3DES" in assets


def wire(*fields: bytes) -> bytes:
    return b"".join(len(f).to_bytes(4, "big") + f for f in fields)


@pytest.mark.parametrize("cipher,kdf", [(b"none", b"none"), (b"aes256-ctr", b"bcrypt")])
def test_openssh_key(cipher, kdf):
    public = wire(b"ssh-ed25519", b"p" * 32)
    raw = b"openssh-key-v1\x00" + wire(cipher, kdf, b"") + (1).to_bytes(4, "big")
    raw += wire(public, SECRET * 4)
    assets = found("id_ed25519", pem(raw, "OPENSSH PRIVATE KEY"))
    assert assets["EDDSA"] == (None, "Ed25519", "private-key")
    assert ("AES-256" in assets, "BCRYPT" in assets) == (cipher != b"none", cipher != b"none")


def test_java_keystore_lists_certificates_and_skips_keys():
    der = certificate(spki(RSA_KEY, 2048), RSA_SHA256)
    stamp, kind = b"\0" * 8, b"\0\x05X.509"
    key_entry = (
        (1).to_bytes(4, "big") + b"\0\x01k" + stamp + wire(SECRET)
        + (1).to_bytes(4, "big") + kind + wire(der)
    )  # fmt: skip
    trusted = (2).to_bytes(4, "big") + b"\0\x01c" + stamp + kind + wire(der)
    raw = b"\xfe\xed\xfe\xed" + (2).to_bytes(4, "big") + (2).to_bytes(4, "big")
    assets = found("s.jks", raw + key_entry + trusted)
    assert assets["RSA"][0] == 2048 and assets["UNKNOWN"][2] == "keystore"
    for end in range(0, len(raw + key_entry), 7):  # cut short anywhere: still no error
        found("s.jks", (raw + key_entry)[:end])


def test_pkcs12_names_its_protection():
    mac = seq(seq(seq(oid("1.3.14.3.2.26"), tlv(5)), tlv(4, b"m" * 20)), tlv(4, b"salt"))
    bag = seq(oid("1.2.840.113549.1.12.1.3"), seq(tlv(4, b"salt"), tlv(2, b"\x08\x00")))
    raw = seq(tlv(2, b"\x03"), seq(oid("1.2.840.113549.1.7.1"), tlv(0xA0, tlv(4, seq(bag)))), mac)
    assets = found("s.p12", raw)
    assert assets["3DES"][2] == "key-protection" and assets["HMAC"][1] == "SHA-1"


def test_json_web_keys():
    modulus = base64.urlsafe_b64encode(b"\xc0" * 256).decode().rstrip("=")
    keys = [
        {"kty": "RSA", "n": modulus, "e": "AQAB"},
        {"kty": "EC", "crv": "P-384", "x": "a", "y": "b"},
        {"kty": "OKP", "crv": "Ed25519", "x": "a", "d": SECRET.decode()},
    ]
    assets = found("keys.json", json.dumps({"keys": keys}, indent=1))
    assert assets["RSA"][0] == 2048 and assets["ECDSA"][1] == "P-384"
    assert assets["EDDSA"][2] == "private-key"
    assert found("package.json", '{"name": "x", "keys": [1, "a"]}') == {}
