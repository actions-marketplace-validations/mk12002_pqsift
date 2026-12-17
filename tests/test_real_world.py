"""Cases taken from what a scan of well-known open-source projects missed or got wrong.

Each line is a common way to write the thing in that language, reduced to its
core. A line that expects nothing guards against a false alarm seen in the wild.
"""

from __future__ import annotations

from pathlib import PurePosixPath

import pytest

from pqsift.core import engine
from pqsift.core.severity import assess
from pqsift.detectors.go_det import GoDetector
from pqsift.detectors.registry import all_detectors
from pqsift.rules.algorithms import lookup
from pqsift.rules.guidance import replacement_for


def scan(name: str, text: str) -> set[str]:
    path = PurePosixPath(name)
    return {
        asset.algorithm
        for detector in all_detectors()
        if detector.applies_to(path)
        for asset in detector.detect(path, text)
    }


CASES = [
    # -- Ruby
    ("a.rb", "Digest::SHA256.hexdigest(domain)", {"SHA-256"}),
    ("a.rb", "x = ::Digest::MD5.file(path).hexdigest", {"MD5"}),
    ("a.rb", "MyApp::Digest::MD5.run", set()),
    ("a.rb", "OpenSSL::Digest.base64digest('sha256', body)", {"SHA-256"}),
    ("a.rb", "OpenSSL::Digest.new 'SHA1'", {"SHA-1"}),
    ("a.rb", "OpenSSL::HMAC.hexdigest('SHA256', key, data)", {"HMAC"}),
    ("a.rb", "OpenSSL::HMAC.digest(OpenSSL::Digest.new('sha1'), key, data)", {"HMAC", "SHA-1"}),
    ("a.rb", "cipher = OpenSSL::Cipher.new 'aes-256-cbc'", {"AES-256"}),
    ("a.rb", "NAME = 'des-ede3-cbc'\nc = OpenSSL::Cipher.new(NAME)", {"3DES"}),
    ("a.rb", "c = OpenSSL::Cipher::AES.new(128, :CBC)", {"AES-128"}),
    ("a.rb", "key = OpenSSL::PKey.generate_key('ed25519')", {"EDDSA"}),
    ("a.rb", "key = OpenSSL::PKey.generate_key('ml-dsa-44')", {"ML-DSA"}),
    ("a.rb", "key = OpenSSL::PKey::EC.generate('prime256v1')", {"ECDSA"}),
    ("a.rb", "rescue OpenSSL::PKey::PKeyError", set()),
    ("a.rb", "rescue OpenSSL::Cipher::CipherError", set()),
    ("a.rb", "OpenSSL::KDF.pbkdf2_hmac(pw, salt: s, iterations: 9, length: 32, hash: 'sha256')",
     {"PBKDF2"}),
    ("a.rb", "JWT.encode payload, key, 'RS256'", {"RSA"}),
    ("a.rb", "JWT.decode(token, key, true, algorithm: 'HS256')", {"HMAC"}),
    ("a.rb", "class User\n  has_secure_password\nend", {"BCRYPT"}),
    ("a.rb", "class User\n  has_secure_password algorithm: :argon2\nend", {"ARGON2"}),
    ("a.rb", "ctx.min_version = OpenSSL::SSL::TLS1_VERSION", {"TLS-1.0"}),
    # -- PHP
    ("a.php", "<?php $h = \\hash('sha256', $x);", {"SHA-256"}),
    ("a.php", "<?php $h = hash('xxh128', $x);", set()),
    ("a.php", "<?php $h = hash_hmac('sha1', $x, $k);", {"HMAC", "SHA-1"}),
    ("a.php", "<?php $table->sha1('x'); Foo::md5('y'); function md5($a) {}", set()),
    ("a.php", "<?php $h = md5_file($f);", {"MD5"}),
    ("a.php", "<?php $h = array_map('md5', $list);", {"MD5"}),
    ("a.php", "<?php const C = 'aes-128-cbc'; openssl_encrypt($d, C, $k);", {"AES-128"}),
    ("a.php", "<?php openssl_sign($d, $s, $k, OPENSSL_ALGO_SHA256);", {"SHA-256"}),
    ("a.php", "<?php openssl_sign($d, $s, $k);", {"SHA-1"}),
    ("a.php", "<?php openssl_public_encrypt($d, $o, $k);", {"RSA"}),
    ("a.php", "<?php password_hash($p, PASSWORD_DEFAULT);", {"BCRYPT"}),
    ("a.php", "<?php return ['cipher' => 'AES-256-CBC', 'name' => 'md5'];", {"AES-256"}),
    ("a.php", "<?php return ['driver' => 'redis'];", set()),
    ("a.php", "<?php JWT::encode($p, $k, 'HS256');", {"HMAC"}),
    ("a.php", "<?php use phpseclib3\\Crypt\\RSA; $k = RSA::createKey(1024);", {"RSA"}),
    ("a.php", "<?php mcrypt_encrypt(MCRYPT_DES, $k, $d, MCRYPT_MODE_ECB);", {"DES"}),
    ("a.inc", "mov eax, md5(1)", set()),
    # -- Rust
    ("a.rs", "use sha2::Sha512;", {"SHA-512"}),
    ("a.rs", "use sha2::{\n    Digest,\n    Sha384,\n};", {"SHA-384"}),
    ("a.rs", "let h = sha2::Sha256::digest(data);", {"SHA-256"}),
    ("a.rs", "type H = Hmac<Sha1>;", {"HMAC", "SHA-1"}),
    ("a.rs", "let d = md5::compute(data);", {"MD5"}),
    ("a.rs", "v.push(NamedGroup::X25519);", {"ECDH"}),
    ("a.rs", "SignatureScheme::ECDSA_NISTP256_SHA256", {"ECDSA"}),
    ("a.rs", "cipher_suite::TLS13_AES_256_GCM_SHA384", {"TLS_AES_256_GCM_SHA384"}),
    ("a.rs", "use aws_lc_rs::kem;\nlet k = kem::ML_KEM_768;", {"ML-KEM"}),
    ("a.rs", "use ring::signature::ED25519;", {"EDDSA"}),
    ("a.rs", "const ED25519: u16 = 7;", set()),
    ("a.rs", "PKey::generate_x25519()", {"ECDH"}),
    # -- C and Objective-C
    ("a.c", "ret = wc_ed25519_sign_msg(m, n, s, &l, &k);", {"EDDSA"}),
    ("a.c", "wc_ShaUpdate(&sha, p, n);", {"SHA-1"}),
    ("a.c", "wc_Sha256Update(&sha, p, n);", {"SHA-256"}),
    ("a.c", "gcry_md_open(&h, GCRY_MD_MD5, 0);", {"MD5"}),
    ("a.c", "gnutls_hash_fast(GNUTLS_DIG_SHA1, d, n, o);", {"SHA-1"}),
    ("a.c", 'tfm = crypto_alloc_skcipher("cbc(des3_ede)", 0, 0);', {"3DES"}),
    ("a.c", 'tfm = crypto_alloc_shash("hmac(sha1)", 0, 0);', {"HMAC", "SHA-1"}),
    ("a.c", "CK_MECHANISM m = { CKM_RSA_PKCS_KEY_PAIR_GEN, NULL, 0 };", {"RSA"}),
    ("a.c", "psa_hash_compute(PSA_ALG_SHA_256, i, n, o, s, &l);", {"SHA-256"}),
    ("a.m", "CCCrypt(kCCEncrypt, kCCAlgorithmDES, 0, k, 8, iv, i, n, o, s, &l);", {"DES"}),
    ("a.m", "CC_MD5(d, n, o);", {"MD5"}),
    ("pkcs11.h", "#define CKM_MD5 (0x210UL)", set()),
    ("a.c", "wc_ed25519_free(&k);", set()),
    ("a.rs", "let s = [MlDsa44, MlDsa65];", {"ML-DSA"}),
    ("a.rs", "use super::backend::aead;\nlet a = &aead::AES_128_GCM;", {"AES-128"}),
    # -- SSH lists in any language
    ("a.h", '#define K \\\n "mlkem768x25519-sha256," \\\n "sntrup761x25519-sha512,"',
     {"X25519MLKEM768", "sntrup761x25519"}),
    ("a.go", 'var k = []string{"diffie-hellman-group1-sha1"}', {"DH"}),
    ("a.c", '"the ssh-rsa key is old"', set()),
    ("a.c", '"rsa-sha2-256-cert-v01@openssh.com",', {"RSA"}),
    ("a.ts", 'const kind = "ssh-rsa";', {"RSA"}),
    ("a.c", 'x = "ssh-rsa,ssh-dss";', {"RSA", "SHA-1", "DSA"}),
    ("a.go", 'k := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEhqijL7pXZXcbUkBAXYyGiIuh/dRGt/OdlLZQ5tKZ8r"',
     {"EDDSA"}),
    # -- SASL logins
    ("a.java", 'String m = "SCRAM-SHA-256";', {"HMAC", "PBKDF2"}),
    ("a.kt", 'if (mechanisms.contains("CRAM-MD5")) {', {"HMAC", "MD5"}),
    ("a.java", 'connect("DIGEST-MD5");', {"MD5"}),
    ("a.java", 'throw new Error("AUTH CRAM-MD5 failed");', set()),
    # -- helpers with the algorithm in their name or first text
    ("a.c", "ngx_md5_init(&md5);", {"MD5"}),
    ("a.c", "secp256k1_sha256_initialize(&h);", {"SHA-256"}),
    ("a.c", 'md_ctx_init(md5_ctx, "MD5");', {"MD5"}),
    ("a.c", "#ifdef TLS1_3_VERSION\nint x;\n#endif", set()),
    ("a.kt", "import okio.HashingSink\nval s = HashingSink.sha512(sink)", {"SHA-512"}),
    ("a.java", "import okio.ByteString;\nString k = ByteString.encodeUtf8(u).sha1().hex();",
     {"SHA-1"}),
    ("a.kt", "val k = text(u).sha1()", set()),
    ("a.cs", "var t = JWT.Encode(p, rsa, JwsAlgorithm.RS256);", {"RSA"}),
    ("a.cs", "var rsa = cert.GetRSAPrivateKey();", {"RSA"}),
    ("a.py", "import M2Crypto\nk = M2Crypto.RSA.load_key_string(d)", {"RSA"}),
    ("a.php", "<?php use phpseclib3\\Crypt\\RSA; $k = RSA::loadPrivateKey($pem);", {"RSA"}),
    ("a.php", "<?php use phpseclib3\\Crypt\\RSA; $k = $k->withMGFHash('sha512');", {"SHA-512"}),
    ("a.rs", "let k = p384::ecdsa::SigningKey::from(key);", {"ECDSA"}),
    ("a.rs", "rsa::pkcs1v15::VerifyingKey::<sha2::Sha256>::new(k);", {"RSA"}),
    ("a.d.ts", 'generateKey(algorithm: "X25519" | { name: "X25519" }): void;', set()),
    ("a.json", '{"curve": "secp256k1"}', {"ECDSA"}),
    ("a.json", '{"curve": "secp256r1", "algorithm": "ECDSA"}', {"ECDSA"}),
    ("a.json", '[\n  "Good JWK alg EdDSA: Ed25519 (jwk, object(kty))"\n]', set()),
    # -- Swift
    ("a.swift", 'let names = ["algid:sign:RSA:SHA256": "x"]', set()),
    ("a.swift", "let d = SHA256.hash(data: x)", {"SHA-256"}),
    ("a.swift", "let m = HMAC<Insecure.SHA1>.authenticationCode(for: d, using: k)",
     {"HMAC", "SHA-1"}),
    ("a.swift", "let a: SecKeyAlgorithm = .rsaSignatureMessagePKCS1v15SHA256", {"RSA"}),
    ("a.swift", "import CryptoSwift\nlet c = try AES(key: k, blockMode: ECB())", {"AES"}),
    ("a.swift", "import CryptoSwift\nlet h = name.md5()", {"MD5"}),
    ("a.swift", "let h = name.md5()", set()),
    ("a.swift", "import CryptoSwift\nlet h = SHA2(variant: .sha384).calculate(for: b)",
     {"SHA-384"}),
    ("a.swift", "import CryptoSwift\nlet h = HMAC(key: k, variant: .sha2(.sha256))", {"HMAC"}),
    # -- functions passed on, and wrappers that are used everywhere
    ("a.py", "from hashlib import sha256\ncheck(path, hash_func=sha256)", {"SHA-256"}),
    ("a.py", "import hashlib, hmac\nhmac.new(k, m, hashlib.sha1)", {"HMAC", "SHA-1"}),
    ("a.py", "from werkzeug.security import generate_password_hash\ngenerate_password_hash(p)",
     {"SCRYPT"}),
    ("a.rs", "hkdf::Hkdf::<sha2::Sha256>::new(salt, ikm)", {"HKDF"}),
    ("a.rs", "let (ct, ss) = kyber1024::encapsulate(&pk, r);", {"ML-KEM"}),
    ("a.rs", "let kp = mldsa65::generate_key_pair(r);", {"ML-DSA"}),
    ("a.rs", "use libcrux_ml_kem::SHARED_SECRET_SIZE;", {"ML-KEM"}),
    ("a.php", "<?php function sodium_crypto_secretbox_keygen() {}", set()),
    # -- password hashers
    ("A.java", "return new BCryptPasswordEncoder();", {"BCRYPT"}),
    ("A.java", "return new Pbkdf2PasswordEncoder(s, 16, 9, 256);", {"PBKDF2"}),
    ("A.java", "boolean ok = BCrypt.checkpw(p, h);", {"BCRYPT"}),
    ("A.java", 'new MessageDigestPasswordEncoder("MD5");', {"MD5"}),
    ("s.py", 'PASSWORD_HASHERS = ["django.contrib.auth.hashers.MD5PasswordHasher"]', {"MD5"}),
    ("s.py", 'PASSWORD_HASHERS = ["django.contrib.auth.hashers.Argon2PasswordHasher"]',
     {"ARGON2"}),
    ("s.py", 'import hashlib\nhashlib.file_digest(f, "sha256")', {"SHA-256"}),
    ("s.py", "import hashlib\nhashlib.file_digest(f, hashlib.md5)", {"MD5"}),
    # -- configuration: sentences are not settings
    ("fr.yml", "digest: Les images sont basées sur des couleurs", set()),
    ("sq.yml", "digest: I dërguar vetëm pas një periudhe dhe vetëm nëse", set()),
    ("a.yml", "algorithm: RSA with SHA256", {"RSA", "SHA-256"}),
    ("a.yml", "SSH_DISABLE_KEX: diffie-hellman-group1-sha1", set()),
    ("a.conf", "ssl_ciphers ALL:+RC4:+SSLv3;", {"RC4"}),
]  # fmt: skip


@pytest.mark.parametrize(("name", "text", "expected"), CASES, ids=[c[1][:45] for c in CASES])
def test_seen_in_real_projects(name: str, text: str, expected: set[str]):
    assert scan(name, text) == expected


def test_every_reported_algorithm_can_be_judged():
    for name, text, _ in CASES:
        path = PurePosixPath(name)
        for detector in all_detectors():
            for asset in detector.detect(path, text) if detector.applies_to(path) else []:
                info = lookup(asset.algorithm)
                assert info is not None, asset.algorithm
                assert assess(asset, info).justification


def test_parameters_are_read():
    path = PurePosixPath("a.php")
    text = (
        "<?php $k = openssl_pkey_new(['private_key_bits' => 1024, "
        "'private_key_type' => OPENSSL_KEYTYPE_RSA]);"
    )
    from pqsift.detectors.php_det import PHPDetector
    from pqsift.detectors.ruby_det import RubyDetector
    from pqsift.detectors.rust_det import RustDetector

    (rsa,) = PHPDetector().detect(path, text)
    assert rsa.key_size == 1024
    (rsa,) = RubyDetector().detect(PurePosixPath("a.rb"), "OpenSSL::PKey::RSA.new 3072")
    assert rsa.key_size == 3072
    (ec,) = RustDetector().detect(PurePosixPath("a.rs"), "EcGroup::from_curve_name(Nid::SECP384R1)")
    assert ec.curve == "P-384"


@pytest.mark.parametrize(
    "name,code,priority",
    [
        ("a.php", "<?php\nreturn sha1($password.$salt);", "P0"),
        ("a.php", "<?php\n$u['p'] = md5(md5($password));", "P0"),
        ("a.go", 'import "crypto/sha256"\nhash := sha256.New()\n_, err := hash.Write([]byte(password + salt))', "P2"),
        ("A.java", 'MessageDigest md = MessageDigest.getInstance("MD5");\nString input = plainPassword + salt;', "P0"),
        ("a.py", "import hashlib\nh = hashlib.sha256(password.encode()).hexdigest()", "P2"),
        ("a.js", "crypto.createHash('sha512').update(user.password).digest('hex')", "P2"),
    ],
)  # fmt: skip
def test_a_fast_hash_on_a_password_needs_a_slow_one(tmp_path, name, code, priority):
    (tmp_path / name).write_text(code, encoding="utf-8")
    found = [f for f in engine.scan(tmp_path, all_detectors()).findings if f.asset.password_use]
    assert [f.assessment.priority.value for f in found] == [priority]
    assert "Argon2id" in (replacement_for(found[0]) or "")


@pytest.mark.parametrize(
    "name,code",
    [
        ("a.py", "import hashlib\nhashlib.pbkdf2_hmac('sha256', password, salt, 600000)"),
        ("a.py", "import hashlib\nhashlib.sha256(data).hexdigest()"),
        ("a.php", "<?php\n$key = 'password-reset:' . sha1(strtolower($email));"),
        ("a.py", "import hashlib\nha1 = hashlib.md5(f'{user}:{realm}:{password}'.encode())"),
        ("a.php", "<?php\n$random = md5(rand(1, 9));\n$x = 1;\n$hash = strong($password . $salt);"),
        ("a.php", "<?php\nassertEquals(hash('sha256', 'x'), $model->password);"),
        ("a.php", "<?php\nreturn hash('sha256', $user->getEmailForPasswordReset());"),
        ("a.php", "<?php\n$token = sha1($salt . $user . $conf->apiPasswordHash);"),
        ("a.go", 'import "crypto/sha256"\nsum := sha256.Sum256([]byte("session:" + u.Salt + ":" + u.Password))'),
    ],
)  # fmt: skip
def test_other_hashes_are_not_taken_for_password_storage(tmp_path, name, code):
    (tmp_path / name).write_text(code, encoding="utf-8")
    assert not [f for f in engine.scan(tmp_path, all_detectors()).findings if f.asset.password_use]


def test_the_key_size_is_read_from_a_go_parameter():
    code = 'import "crypto/aes"\nfunc open(key [32]byte) { block, err := aes.NewCipher(key[:]) }'
    (aes,) = GoDetector().detect(PurePosixPath("a.go"), code)
    assert aes.key_size == 256
