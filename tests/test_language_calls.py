"""One line of real API usage per case, across the languages with rich detectors."""

from __future__ import annotations

from pathlib import PurePosixPath

import pytest

from lattice.detectors.c_cpp_det import CCppDetector
from lattice.detectors.csharp_det import CSharpDetector
from lattice.detectors.go_det import GoDetector
from lattice.detectors.java_det import JavaDetector
from lattice.detectors.javascript_det import JavaScriptDetector
from lattice.detectors.python_det import PythonDetector
from lattice.detectors.rust_det import RustDetector
from lattice.detectors.swift_det import SwiftDetector

GO = "package m\nimport (\n%s\n)\nfunc f() {\n%s\n}\n"


def go(imports: str, body: str) -> str:
    return GO % ("\n".join(f'"{i}"' for i in imports.split()), body)


JS = "const crypto = require('crypto');\n"
PY_ASYM = "from cryptography.hazmat.primitives.asymmetric import %s\n"

CASES = [
    # -- Java
    (JavaDetector, "A.java", 'Cipher.getInstance("DESede/CBC/PKCS5Padding");', {"3DES"}),
    (JavaDetector, "A.java", 'Mac.getInstance("HmacSHA1");', {"HMAC", "SHA-1"}),
    (JavaDetector, "A.java", 'KeyPairGenerator.getInstance("ML-KEM-768");', {"ML-KEM"}),
    (JavaDetector, "A.java", 'KeyAgreement.getInstance("X25519");', {"ECDH"}),
    (JavaDetector, "A.java", 'Signature.getInstance("SHA1withDSA");', {"DSA", "SHA-1"}),
    (JavaDetector, "A.java", 'SSLContext.getInstance("TLSv1");', {"TLS-1.0"}),
    (JavaDetector, "A.java", '// MessageDigest.getInstance("MD5");', set()),
    (JavaDetector, "A.java", "DigestUtils.md5Hex(data);", {"MD5"}),
    # -- JavaScript
    (JavaScriptDetector, "a.js", JS + "crypto.createHmac('sha1', k);", {"HMAC", "SHA-1"}),
    (JavaScriptDetector, "a.js", JS + "crypto.createDiffieHellman(1024);", {"DH"}),
    (JavaScriptDetector, "a.js", JS + "crypto.createECDH('secp256k1');", {"ECDH"}),
    (JavaScriptDetector, "a.js", JS + "crypto.generateKeyPairSync('ed25519');", {"EDDSA"}),
    (JavaScriptDetector, "a.js", JS + "crypto.generateKeyPairSync('ml-kem-768');", {"ML-KEM"}),
    (JavaScriptDetector, "a.js", JS + "jwt.sign(p, k, { algorithm: 'RS256' });", {"RSA"}),
    (JavaScriptDetector, "a.js", "crypto.subtle.digest('SHA-1', data);", {"SHA-1"}),
    (JavaScriptDetector, "a.js", JS + "/* crypto.createHash('md5') */", set()),
    # -- Go
    (GoDetector, "a.go", go("crypto/des", "des.NewTripleDESCipher(k)"), {"3DES"}),
    (GoDetector, "a.go", go("crypto/rc4", "rc4.NewCipher(k)"), {"RC4"}),
    (GoDetector, "a.go", go("crypto/ecdh", "ecdh.X25519().GenerateKey(r)"), {"ECDH"}),
    (GoDetector, "a.go", go("crypto/mlkem", "mlkem.GenerateKey1024()"), {"ML-KEM"}),
    (GoDetector, "a.go", go("crypto/ed25519", "ed25519.GenerateKey(r)"), {"EDDSA"}),
    (
        GoDetector,
        "a.go",
        go("crypto/hmac crypto/sha1", "hmac.New(sha1.New, k)"),
        {"HMAC", "SHA-1"},
    ),
    (
        GoDetector,
        "a.go",
        go("crypto/ecdsa crypto/elliptic", "ecdsa.GenerateKey(elliptic.P384(), r)"),
        {"ECDSA"},
    ),
    (
        GoDetector,
        "a.go",
        go("crypto/tls", "_ = tls.Config{MinVersion: tls.VersionTLS10}"),
        {"TLS-1.0"},
    ),
    # -- C
    (CCppDetector, "a.c", "EVP_aes_128_cbc();", {"AES-128"}),
    (CCppDetector, "a.c", "EVP_des_ede3_cbc();", {"3DES"}),
    (CCppDetector, "a.c", "RSA_generate_key_ex(r, 1024, e, NULL);", {"RSA"}),
    (CCppDetector, "a.c", "HMAC(EVP_sha1(), k, n, d, m, o, &l);", {"HMAC", "SHA-1"}),
    (CCppDetector, "a.c", 'EVP_PKEY_Q_keygen(NULL, NULL, "ML-KEM-768");', {"ML-KEM"}),
    (CCppDetector, "a.c", "EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);", {"ECDSA"}),
    (CCppDetector, "a.c", "/* MD5_Init(&c); */", set()),
    # -- C#
    (CSharpDetector, "a.cs", "SHA1.HashData(d);", {"SHA-1"}),
    (CSharpDetector, "a.cs", "new TripleDESCryptoServiceProvider();", {"3DES"}),
    (CSharpDetector, "a.cs", "ECDsa.Create(ECCurve.NamedCurves.nistP256);", {"ECDSA"}),
    (CSharpDetector, "a.cs", 'HashAlgorithm.Create("MD5");', {"MD5"}),
    (CSharpDetector, "a.cs", "MLKem.GenerateKey(MLKemAlgorithm.MLKem768);", {"ML-KEM"}),
    (CSharpDetector, "a.cs", "o.SslProtocols = SslProtocols.Tls11;", {"TLS-1.1"}),
    (CSharpDetector, "a.cs", "var a = SecurityAlgorithms.HmacSha256;", {"HMAC"}),
    (CSharpDetector, "a.cs", "k.SignData(d, HashAlgorithmName.SHA1, p);", {"SHA-1"}),
    # -- Python
    (PythonDetector, "a.py", PY_ASYM % "x25519" + "x25519.X25519PrivateKey.generate()", {"ECDH"}),
    (PythonDetector, "a.py", PY_ASYM % "dh" + "dh.generate_parameters(2, 1024)", {"DH"}),
    (PythonDetector, "a.py", PY_ASYM % "dsa" + "dsa.generate_private_key(2048)", {"DSA"}),
    (
        PythonDetector,
        "a.py",
        PY_ASYM % "mlkem" + "mlkem.MLKEM768PrivateKey.generate()",
        {"ML-KEM"},
    ),
    (PythonDetector, "a.py", "import jwt\njwt.encode(p, k, algorithm='ES256')", {"ECDSA"}),
    (PythonDetector, "a.py", "import hmac\nhmac.new(k, m, 'md5')", {"HMAC", "MD5"}),
    (PythonDetector, "a.py", "import hashlib\ngetattr(hashlib, 'sha1')(b'')", {"SHA-1"}),
    (PythonDetector, "a.py", "import hashlib\nA = 'sha' + '1'\nhashlib.new(A)", {"SHA-1"}),
    (
        PythonDetector,
        "a.py",
        "import hashlib, os\nhashlib.new(os.environ.get('ALG', 'md5'))",
        {"MD5"},
    ),
    (PythonDetector, "a.py", "import oqs\noqs.KeyEncapsulation('ML-KEM-512')", {"ML-KEM"}),
    (PythonDetector, "a.py", "from nacl.public import PrivateKey\nPrivateKey.generate()", {"ECDH"}),
    (
        PythonDetector,
        "a.py",
        "import ssl\nc = ssl.create_default_context()\nc.set_ciphers('ECDHE-RSA-AES128-SHA:!MD5')",
        {"TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"},
    ),
    (PythonDetector, "a.py", "import hashlib\nhashlib.new(user_choice)", set()),
    (PythonDetector, "a.py", "import hashlib\nx = 2 * 3\nx = x - 1\nhashlib.md5(b'')", {"MD5"}),
    (PythonDetector, "a.py", "import hashlib\nA = A + '1'\nhashlib.new('%s' % A)", set()),
    # -- Rust, Swift
    (RustDetector, "a.rs", "let g = kx_group::X25519MLKEM768;", {"X25519MLKEM768"}),
    (RustDetector, "a.rs", "// RsaPrivateKey::new(&mut rng, 1024)", set()),
    (SwiftDetector, "a.swift", "let k = try MLKEM768.PrivateKey()", {"ML-KEM"}),
]


@pytest.mark.parametrize(("detector", "name", "code", "expected"), CASES)
def test_call(detector, name, code, expected):
    found = {
        a.algorithm
        for a in detector().detect(PurePosixPath(name), code + "\n")
        if a.usage_family != "library"
    }
    assert found == expected


def _one(detector, name, code, algorithm):
    return next(a for a in detector().detect(PurePosixPath(name), code) if a.algorithm == algorithm)


def test_key_sizes_come_from_constants_and_later_lines():
    code = (
        'static final int BITS = 1024;\nKeyPairGenerator g = KeyPairGenerator.getInstance("RSA");\n'
        "g.initialize(BITS);\n"
    )
    assert _one(JavaDetector, "A.java", code, "RSA").key_size == 1024
    code = "crypto.generateKeyPairSync('rsa', {\n  modulusLength: 1024,\n});\n"
    assert _one(JavaScriptDetector, "a.js", code, "RSA").key_size == 1024
    code = go("crypto/rsa", "const bits = 1024\nrsa.GenerateKey(r, bits)")
    assert _one(GoDetector, "a.go", code, "RSA").key_size == 1024
    code = "var r = RSA.Create();\nr.KeySize = 1024;\n"
    assert _one(CSharpDetector, "a.cs", code, "RSA").key_size == 1024


def test_non_security_hash_is_recorded_as_such():
    code = "import hashlib\nhashlib.md5(b'', usedforsecurity=False)\n"
    assert _one(PythonDetector, "a.py", code, "MD5").security_use is False


def test_rsa_key_used_only_for_signing_is_a_signature_key():
    sign = go("crypto/rsa", "k, _ := rsa.GenerateKey(r, 2048)\nrsa.SignPSS(r, k, h, d, nil)")
    assert _one(GoDetector, "a.go", sign, "RSA").usage_family == "signature"
    skip = go("crypto/rsa crypto/tls", "rsa.GenerateKey(r, 2048)\nc.InsecureSkipVerify = true")
    assert _one(GoDetector, "a.go", skip, "RSA").usage_family is None
