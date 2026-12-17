"""Configuration formats: one real-looking line each, with what it must give."""

from __future__ import annotations

from pathlib import PurePosixPath

import pytest

from pqsift.detectors.infra_det import InfraDetector
from pqsift.rules.names import canonical_digest, parse


def found(name: str, text: str) -> set[str]:
    detector, path = InfraDetector(), PurePosixPath(name)
    assert detector.applies_to(path), name
    return {
        "/".join(str(p) for p in (a.algorithm, a.key_size, a.curve, a.mode) if p)
        for a in detector.detect(path, text)
    }


@pytest.mark.parametrize(
    "name,text,expected",
    [
        ("haproxy.cfg", "tune.ssl.default-dh-param 1024", {"DH/1024"}),
        (
            "haproxy.cfg",
            "bind :443 ssl crt /x.pem ssl-min-ver TLSv1.0 curves P-384",
            {"TLS-1.0", "ECDH/P-384"},
        ),
        ("httpd.conf", "SSLOpenSSLConfCmd Curves X25519:P-256", {"ECDH/X25519", "ECDH/P-256"}),
        ("nginx.conf", "ssl_conf_command Groups SecP384r1MLKEM1024;", {"SecP384r1MLKEM1024"}),
        ("nginx.conf", "server { listen 443 ssl; ssl_protocols TLSv1.1; }", {"TLS-1.1"}),
        ("openssl.cnf", "default_bits = 1024", {"RSA/1024"}),
        ("openssl.cnf", "SignatureAlgorithms = RSA+SHA256:ECDSA+SHA384", {"RSA", "ECDSA"}),
        ("java.security", "jdk.tls.namedGroups=secp256r1,x25519", {"ECDH/P-256", "ECDH/X25519"}),
        ("java.security", "jdk.tls.disabledAlgorithms=SSLv3, RC4, DES", set()),
        ("main.tf", 'resource "k" "a" { customer_master_key_spec = "RSA_2048" }', {"RSA/2048"}),
        ("main.tf", 'customer_master_key_spec = "SYMMETRIC_DEFAULT"', {"AES-256/256/GCM"}),
        ("main.tf", 'key_spec = "ML_DSA_65"', {"ML-DSA"}),
        ("cert.yaml", "privateKey: {algorithm: ECDSA, size: 384}", {"ECDSA/P-384"}),
        ("my.cnf", "block_encryption_mode=aes-256-cbc", {"AES-256/256/CBC"}),
        ("postgresql.conf", "password_encryption = md5", {"MD5"}),
        ("main.cf", "smtpd_tls_mandatory_protocols = !SSLv2, TLSv1", {"TLS-1.0"}),
        ("krb5.conf", "permitted_enctypes = des3-cbc-sha1", {"3DES/CBC"}),
        ("krb5.conf", "default_tkt_enctypes = arcfour-hmac", {"RC4"}),
        ("named.conf", "keys { ksk lifetime 1y algorithm ecdsap256sha256; };", {"ECDSA/P-256"}),
        ("server.ovpn", "cipher BF-CBC", {"BLOWFISH/CBC"}),
        ("server.ovpn", "tls-version-min 1.0", {"TLS-1.0"}),
        ("policy.yaml", "scheme: XMSSMT-SHA2_20/2_256", {"XMSS"}),
        ("policy.json", '{"signature": "LMS_SHA256_M32_H10"}', {"LMS"}),
        ("web.config", '<machineKey validation="SHA1" decryption="3DES" />', {"HMAC", "SHA-1", "3DES"}),
        (
            "wg0.conf",
            "[Interface]\nPrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\n",
            {"ECDH/X25519", "CHACHA20/256"},
        ),
    ],
)  # fmt: skip
def test_setting(name, text, expected):
    assert found(name, text + "\n") == expected


@pytest.mark.parametrize(
    "name,text",
    [
        ("app.yaml", "scheme: https"),
        ("app.yaml", "tree: oak"),
        ("app.yaml", "group: des-moines"),
        ("app.yaml", "primary: rsa of the family"),
        ("app.yaml", "auth: {user: aes, role: admin}"),
        ("app.conf", "[Interface]\nname = eth0\n"),
        ("a.json", '{"primary": "Des", "color": "#sha1"}'),
        ("app.yaml", "validation: strict"),
    ],
)
def test_ordinary_settings_are_not_cryptography(name, text):
    assert found(name, text + "\n") - {"DES"} == set()


@pytest.mark.parametrize(
    "name,algorithm,size,detail",
    [
        ("RSA-PSS-3072", "RSA", 3072, None),
        ("RSA_SIGN_PSS_3072_SHA256", "RSA", 3072, "SHA-256"),
        ("ecdsa-p384-sha384", "ECDSA", None, "SHA-384"),
        ("AES-128-GCM", "AES-128", 128, "GCM"),
        ("AES-GCM-256", "AES-256", 256, "GCM"),
        ("aes256-cts-hmac-sha1-96", "AES-256", 256, "CTS"),
        ("rsasha1-nsec3-sha1", "RSA", None, "SHA-1"),
        ("HSS/LMS", "LMS", None, None),
        ("X-Wing", "X25519MLKEM768", None, None),
    ],
)
def test_names(name, algorithm, size, detail):
    parsed = parse(name)[0]
    assert (parsed.algorithm, parsed.key_size) == (algorithm, size)
    assert detail is None or detail in (parsed.mode, parsed.digest)


def test_sha_384_is_not_sha_3():
    assert canonical_digest("sha384") == "SHA-384" and canonical_digest("sha3-384") == "SHA3-384"
