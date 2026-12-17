"""Certificates, requests, parameters and SSH keys, built as DER in the test."""

from __future__ import annotations

import base64
from pathlib import PurePosixPath

from pqsift.core.der import decode_oid, looks_like_certificate
from pqsift.core.engine import scan
from pqsift.detectors.config_det import ConfigDetector
from pqsift.detectors.registry import all_detectors

RSA_KEY, RSA_SHA256 = "1.2.840.113549.1.1.1", "1.2.840.113549.1.1.11"
EC_KEY, P384 = "1.2.840.10045.2.1", "1.3.132.0.34"
ML_DSA_65 = "2.16.840.1.101.3.4.3.18"


def tlv(tag: int, *parts: bytes) -> bytes:
    body = b"".join(parts)
    if len(body) < 0x80:
        return bytes([tag, len(body)]) + body
    size = len(body).to_bytes((len(body).bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(size)]) + size + body


def oid(text: str) -> bytes:
    numbers = [int(n) for n in text.split(".")]
    out = bytearray([numbers[0] * 40 + numbers[1]])
    for number in numbers[2:]:
        chunk = [number & 0x7F]
        while number := number >> 7:
            chunk.append(0x80 | (number & 0x7F))
        out += bytes(reversed(chunk))
    return tlv(0x06, bytes(out))


def seq(*parts: bytes) -> bytes:
    return tlv(0x30, *parts)


def integer(bits: int) -> bytes:
    return tlv(0x02, b"\x00" + ((1 << (bits - 1)) | 1).to_bytes(bits // 8, "big"))


def spki(key_oid: str, bits: int = 2048, curve: str | None = None) -> bytes:
    if curve:
        return seq(seq(oid(key_oid), oid(curve)), tlv(0x03, b"\x00\x04" + b"\x01" * 96))
    if key_oid == RSA_KEY:
        key = seq(integer(bits), tlv(0x02, b"\x01\x00\x01"))
        return seq(seq(oid(key_oid), b"\x05\x00"), tlv(0x03, b"\x00" + key))
    return seq(seq(oid(key_oid)), tlv(0x03, b"\x00" + b"\x07" * 64))


def certificate(key: bytes, signature_oid: str) -> bytes:
    algorithm = seq(oid(signature_oid))
    validity = seq(tlv(0x17, b"250101000000Z"), tlv(0x17, b"341231235959Z"))
    body = seq(tlv(0xA0, tlv(2, b"\x02")), tlv(2, b"\x01"), algorithm, seq(), validity, seq(), key)
    return seq(body, algorithm, tlv(0x03, b"\x00" + b"\x09" * 64))


def pem(label: str, der: bytes) -> str:
    return f"-----BEGIN {label}-----\n{base64.b64encode(der).decode()}\n-----END {label}-----\n"


def detect(name: str, text: str):
    return list(ConfigDetector().detect(PurePosixPath(name), text))


def test_certificate_key_size_and_expiry():
    (asset,) = detect("a.pem", pem("CERTIFICATE", certificate(spki(RSA_KEY, 1024), RSA_SHA256)))
    assert (asset.algorithm, asset.key_size, asset.not_after) == ("RSA", 1024, "2034-12-31")


def test_certificate_with_a_different_key_than_its_issuer():
    text = pem("CERTIFICATE", certificate(spki(EC_KEY, curve=P384), RSA_SHA256))
    assert [(a.algorithm, a.curve, a.key_size) for a in detect("a.crt", text)] == [
        ("ECDSA", "P-384", None),
        ("RSA", None, None),
    ]


def test_post_quantum_certificate():
    (asset,) = detect("a.pem", pem("CERTIFICATE", certificate(spki(ML_DSA_65), ML_DSA_65)))
    assert (asset.algorithm, asset.parameter_set) == ("ML-DSA", "ML-DSA-65")


def test_request_public_key_and_dh_parameters():
    request = seq(
        seq(tlv(2, b"\x00"), seq(), spki(RSA_KEY, 2048), tlv(0xA0, b"")),
        seq(oid(RSA_SHA256)),
        tlv(0x03, b"\x00\x01"),
    )
    (asset,) = detect("a.csr", pem("CERTIFICATE REQUEST", request))
    assert (asset.algorithm, asset.key_size, asset.material) == ("RSA", 2048, "certificate-request")
    (asset,) = detect("k.pem", pem("PUBLIC KEY", spki(EC_KEY, curve=P384)))
    assert (asset.algorithm, asset.curve) == ("ECDSA", "P-384")
    (asset,) = detect("dh.pem", pem("DH PARAMETERS", seq(integer(1024), tlv(2, b"\x02"))))
    assert (asset.algorithm, asset.key_size) == ("DH", 1024)


def test_armor_around_plain_text_is_not_a_certificate():
    assert detect("a.pem", pem("CERTIFICATE", b"just some words")) == []


def test_ssh_rsa_key_size():
    def field(data: bytes) -> bytes:
        return len(data).to_bytes(4, "big") + data

    blob = field(b"ssh-rsa") + field(b"\x01\x00\x01") + field(b"\x00" + b"\xff" * 128)
    line = f"ssh-rsa {base64.b64encode(blob).decode()} me@host\n"
    (asset,) = detect("authorized_keys", 'from="10.0.0.1" ' + line)
    assert (asset.algorithm, asset.key_size) == ("RSA", 1024)


def test_kubernetes_secret_reads_the_certificate_but_not_the_key():
    secret_bytes = b"TOPSECRETKEYBYTES" * 8
    cert = base64.b64encode(
        pem("CERTIFICATE", certificate(spki(RSA_KEY), RSA_SHA256)).encode()
    ).decode()
    key = base64.b64encode(pem("RSA PRIVATE KEY", secret_bytes).encode()).decode()
    assets = detect("secret.yaml", f"data:\n  tls.crt: {cert}\n  tls.key: {key}\n")
    assert [(a.line_number, a.algorithm, a.material) for a in assets] == [
        (2, "RSA", "certificate"),
        (3, "RSA", "private-key"),
    ]
    assert key[40:80] not in repr(assets)
    assert base64.b64encode(secret_bytes).decode()[:20] not in repr(assets)


def test_binary_certificate_is_read_and_of_a_private_key_only_the_label(tmp_path):
    der = certificate(spki(RSA_KEY, 2048), RSA_SHA256)
    private = seq(tlv(2, b"\x00"), integer(2048), tlv(2, b"\x01\x00\x01"))
    assert looks_like_certificate(der) and not looks_like_certificate(private)
    (tmp_path / "a.der").write_bytes(der)
    (tmp_path / "b.der").write_bytes(private)
    found = {f.asset.file_path: f.asset for f in scan(tmp_path, all_detectors()).findings}
    assert found["a.der"].key_size == 2048
    assert found["b.der"].algorithm == "RSA" and "key not read" in found["b.der"].snippet


def test_oid_decoding_is_total():
    assert decode_oid(b"") is None
    assert decode_oid(b"\x2a\x86") is None
    assert decode_oid(oid(ML_DSA_65)[2:]) == ML_DSA_65
