"""Rust detector: RustCrypto crates, the openssl crate, ring, aws-lc-rs and rustls.

Two signals. ``use`` declarations name a crate and often the exact type
(``use sha2::Sha512``), and call sites name an algorithm in a constant or a
type (``Cipher::aes_256_gcm``, ``kx_group::X25519MLKEM768``). MEDIUM confidence:
Rust only warns about an unused ``use``.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from pathlib import PurePath

from pqsift.core.models import CryptoAsset, Family
from pqsift.detectors.base import Detector, Reporter, rsa_usage
from pqsift.detectors.source import Source
from pqsift.rules.names import Parsed, parse

_KDF, _SIG, _KEX, _HASH, _MAC = (
    Family.KDF, Family.SIGNATURE, Family.KEY_EXCHANGE, Family.HASH, Family.MAC,
)  # fmt: skip

#: crate -> what importing it means when the imported type does not say more
_CRATES: dict[str, Parsed] = {
    "md4": Parsed("MD4", _HASH),
    "md5": Parsed("MD5", _HASH),
    "sha1": Parsed("SHA-1", _HASH),
    "sha1_smol": Parsed("SHA-1", _HASH),
    "sha2": Parsed("SHA-256", _HASH),
    "sha3": Parsed("SHA-3", _HASH),
    "blake2": Parsed("BLAKE2", _HASH),
    "blake3": Parsed("BLAKE3", _HASH),
    "ripemd": Parsed("RIPEMD-160", _HASH),
    "aes_gcm": Parsed("AES", mode="GCM"),
    "aes_gcm_siv": Parsed("AES", mode="GCM-SIV"),
    "aes_siv": Parsed("AES", mode="SIV"),
    "chacha20poly1305": Parsed("CHACHA20"),
    "chacha20": Parsed("CHACHA20"),
    "rsa": Parsed("RSA"),
    "dsa": Parsed("DSA", _SIG),
    "ed25519_dalek": Parsed("EDDSA", _SIG),
    "ed25519": Parsed("EDDSA", _SIG),
    "x25519_dalek": Parsed("ECDH", _KEX),
    "p256": Parsed("ECDSA", curve="P-256"),
    "p384": Parsed("ECDSA", curve="P-384"),
    "k256": Parsed("ECDSA", curve="secp256k1"),
    "secp256k1": Parsed("ECDSA", curve="secp256k1"),
    "argon2": Parsed("ARGON2", _KDF),
    "bcrypt": Parsed("BCRYPT", _KDF),
    "scrypt": Parsed("SCRYPT", _KDF),
    "pbkdf2": Parsed("PBKDF2", _KDF),
    "hkdf": Parsed("HKDF", _KDF),
    "hmac": Parsed("HMAC", _MAC),
    "des": Parsed("DES"),
    "rc4": Parsed("RC4"),
    "blowfish": Parsed("BLOWFISH"),
    "ml_kem": Parsed("ML-KEM", _KEX),
    "ml_dsa": Parsed("ML-DSA", _SIG),
    "slh_dsa": Parsed("SLH-DSA", _SIG),
    "pqcrypto_mlkem": Parsed("ML-KEM", _KEX),
    "pqcrypto_mldsa": Parsed("ML-DSA", _SIG),
    "pqc_kyber": Parsed("ML-KEM", _KEX),
    "pqcrypto_kyber": Parsed("ML-KEM", _KEX),
    "pqcrypto_dilithium": Parsed("ML-DSA", _SIG),
    "pqcrypto_sphincsplus": Parsed("SLH-DSA", _SIG),
    "pqcrypto_rainbow": Parsed("RAINBOW", _SIG),
    "pqcrypto_falcon": Parsed("FN-DSA", _SIG),
    "fips203": Parsed("ML-KEM", _KEX),
    "fips204": Parsed("ML-DSA", _SIG),
    "fips205": Parsed("SLH-DSA", _SIG),
    "libcrux_ml_kem": Parsed("ML-KEM", _KEX),
    "libcrux_ml_dsa": Parsed("ML-DSA", _SIG),
    "libcrux_sha3": Parsed("SHA-3", _HASH),
    "p521": Parsed("ECDSA", curve="P-521"),
    "ed448_goldilocks": Parsed("EDDSA", _SIG, curve="Ed448"),
    "x448": Parsed("ECDH", _KEX, curve="X448"),
}
_USE = re.compile(
    r"^[ \t]*(?:pub(?:\([\w ]+\))?\s+)?use\s+(?:::)?(\w+)\b([^;]{0,600})", re.MULTILINE
)

#: RustCrypto and similar types; the name itself is parseable after tidying
_TYPE = (
    r"Md4|Md5|Sha1|Sha224|Sha256|Sha384|Sha512|Sha3_(?:224|256|384|512)|Blake2[bs]\w*|Ripemd160"
    r"|Aes(?:128|192|256)(?:Gcm(?:Siv)?|Ccm|Siv|Ctr)?|X?ChaCha20Poly1305|TdesEde3|Rc4"
    r"|MlKem(?:512|768|1024)|MlDsa(?:44|65|87)"
)
_TYPES_IN_USE = re.compile(rf"\b({_TYPE})\b")
_TYPE_CALL = re.compile(
    rf"\b({_TYPE})\s*+::\s*+(?:<[^>\n]*>\s*+::\s*+)?"
    r"(?:new\w*|default|digest\w*|generate\w*|from_\w+|hash)\s*+\("
)
#: distinctive enough to count wherever they appear
_PARAMETER_SET = re.compile(r"\b(?:MlKem(?:512|768|1024)|MlDsa(?:44|65|87))\b")
#: ``mlkem1024::encapsulate(..)``: libcrux, fips203 and pqcrypto use one module per size
_PQ_MODULE = re.compile(
    r"\b((?:ml_?kem|kyber|ml_?dsa|dilithium)_?\d{2,4})\s*+::\s*+"
    r"(?:generate|encaps|decaps|keypair|sign|verify|detached|open|validate|KG)\w*"
)
_KEYED_TYPE = re.compile(
    rf"\b(Hmac|Hkdf|SimpleHmac|pbkdf2_hmac)\s*+(?:::\s*+)?<\s*+(?:\w+::)*({_TYPE})\b"
)
#: a crate named in full: ``p384::ecdsa::SigningKey::from(k)``
_QUALIFIED = re.compile(
    r"(?<![\w:])(rsa|dsa|p256|p384|p521|k256|ed25519_dalek|x25519_dalek|aes_gcm|chacha20poly1305)"
    r"((?:::\w+){0,3}::(?:\w*Key|Signature|\w*Secret|Oaep|Pss|\w*Gcm\w*|\w*Poly1305))(?:::<[^;\n(]{0,60}>)?::\w+\s*+\("
)
_RANDOM = re.compile(r"\bChaCha20Rng\s*+::\s*+\w+\s*+\(")
_CRATE_CALL = re.compile(
    r"(?<![\w:])(md5|sha1_smol|blake3|bcrypt|argon2|scrypt|pbkdf2)\s*+::\s*+"
    r"(?:compute|hash\w*|verify\w*|scrypt|pbkdf2\w*|Hasher\s*+::\s*+new)\b"
)

#: the openssl crate
_OPENSSL = re.compile(
    r"\b(?:Cipher|SymmCipher)\s*+::\s*+((?:aes|aria|camellia|des|rc4|bf|chacha20|seed|sm4|cast5)\w*)"
    r"|\bMessageDigest\s*+::\s*+((?:md|sha|ripemd|sm3)\w*)"
    r"|\bMd\s*+::\s*+((?:md|sha|ripemd)\w*)\s*+\("
)
_RSA_GENERATE = re.compile(r"\bRsa\s*+::\s*+generate\w*\s*+\(\s*+([\w_]+)?")
_RSA_NEW = re.compile(r"\bRsaPrivateKey\s*+::\s*+new\w*\s*+\(")
_EC_CURVE = re.compile(r"\bNid\s*+::\s*+(X9_62_PRIME256V1|SECP\w+|BRAINPOOL\w+)\b")
_PKEY = re.compile(r"\bPKey\s*+::\s*+generate_(ed25519|x25519|ed448|x448)\b")
_TLS_VERSION = re.compile(
    r"\b(?:SslVersion\s*+::\s*+(SSL3|TLS1(?:_[123])?)|version\s*+::\s*+(TLS1[23]))\b"
)

#: rustls names: group, signature scheme, suite
_RUSTLS = re.compile(
    r"\b(NamedGroup|kx_group|SignatureScheme|CipherSuite|cipher_suite)\s*+::\s*+([A-Za-z]\w+)"
)
#: ring and aws-lc-rs constants; only in files that use one of the two
_RING_FILE = re.compile(r"\b(?:ring|aws_lc_rs)\s*+::|\bextern\s+crate\s+ring\b")
_RING_QUALIFIED = re.compile(
    r"\b(?:digest|aead|agreement|signature|hmac|hkdf|pbkdf2|kem|unstable)\s*+::\s*+([A-Z][A-Z0-9_]+)\b"
)
_RING_BARE = re.compile(
    r"(?<![\w:])((?:ECDSA_P|RSA_P|ECDH_P|PBKDF2_HMAC_|HKDF_SHA|HMAC_SHA|ML_KEM_|ML_DSA_)[A-Z0-9_]+"
    r"|ED25519|X25519|AES_(?:128|256)_GCM(?:_SIV)?|CHACHA20_POLY1305"
    r"|SHA(?:1_FOR_LEGACY_USE_ONLY|256|384|512))\b"
)


def _ring(name: str) -> list[Parsed]:
    """``ECDSA_P256_SHA256_ASN1_SIGNING`` and friends."""
    m = re.match(r"ECDSA_P(\d+)(?:K1)?_(SHA\d+)", name)
    if m:
        curve = "secp256k1" if "P256K1" in name else f"P-{m.group(1)}"
        return [Parsed("ECDSA", _SIG, curve=curve)]
    m = re.match(r"ECDH_P(\d+)$", name)
    if m:
        return [Parsed("ECDH", _KEX, curve=f"P-{m.group(1)}")]
    if name.startswith(("RSA_PKCS1", "RSA_PSS")):
        digest = re.search(r"SHA(\d+)", name)
        parsed = {"1": "SHA-1"}.get(digest.group(1), f"SHA-{digest.group(1)}") if digest else None
        return [Parsed("RSA", _SIG, digest=parsed)]
    m = re.match(r"(HKDF|HMAC|PBKDF2_HMAC)_SHA(1|\d{3})", name)
    if m:
        algorithm = m.group(1).split("_")[0]
        return [
            Parsed(algorithm, _MAC if algorithm == "HMAC" else _KDF, digest=f"SHA-{m.group(2)}")
        ]
    if name.startswith("SHA1"):
        return parse("sha1")
    return parse(re.sub(r"_(?:SIGNING|OPENSSH)$", "", name))


def _type_name(name: str) -> list[Parsed]:
    """``Aes256Gcm``, ``Sha3_256``, ``MlKem768``."""
    name = re.sub(r"^Aes(\d+)(\w+)$", lambda m: f"aes-{m.group(1)}-{m.group(2)}", name)
    name = {"TdesEde3": "3des", "aes-256-GcmSiv": "aes-256-gcm-siv"}.get(name, name)
    if name.startswith("Blake2"):
        name = "blake2"
    return parse(name.removeprefix("X") if name.startswith("XCha") else name)


class RustDetector(Detector):
    """Detector for Rust sources."""

    name = "rust"
    quick_check = True

    def applies_to(self, path: PurePath) -> bool:
        return path.suffix == ".rs"

    def detect(self, path: PurePath, content: str) -> Iterable[CryptoAsset]:
        src = Source(content)
        out = Reporter(path, src.raw_lines, self.name)
        self._types(src, out)
        self._openssl(src, out)
        self._tls(src, out)
        self._imports(src, out)
        ring = _RING_FILE.search(src.tokens)
        for pattern in (_RING_QUALIFIED, _RING_BARE) if ring else (_RING_QUALIFIED,):
            for m in pattern.finditer(src.tokens):
                for parsed in _ring(m.group(1)):
                    out.add(src.line_of(m.start(1)), parsed)
        for m in _PQ_MODULE.finditer(src.tokens):
            for parsed in parse(m.group(1)):
                out.add(src.line_of(m.start()), parsed)
        for m in _PARAMETER_SET.finditer(src.tokens):
            for parsed in parse(m.group()):
                out.add(src.line_of(m.start()), parsed)
        return out.assets

    @staticmethod
    def _imports(src: Source, out: Reporter) -> None:
        """Imports, unless the same algorithm was already found where it is used."""
        used = {a.algorithm for a in out.assets}
        for m in _USE.finditer(src.tokens):
            crate = _CRATES.get(m.group(1))
            if crate is None:
                continue
            exact = [p for t in _TYPES_IN_USE.finditer(m.group(2)) for p in _type_name(t.group(1))]
            same = [p for p in exact if p.algorithm.split("-")[0] == crate.algorithm.split("-")[0]]
            family = None
            if crate.algorithm == "ECDSA" and re.search(r"\b(?:ecdh|diffie_hellman)\b", m.group(2)):
                crate, same = Parsed("ECDH", _KEX, curve=crate.curve), []
            if crate.algorithm == "RSA":
                family, _ = rsa_usage(src.tokens)
            for parsed in same or [crate]:
                if parsed.algorithm in used:
                    continue
                note = f"crate '{m.group(1)}' in use declaration"
                out.add(src.line_of(m.start(1)), parsed, family=family, note=note)

    @staticmethod
    def _types(src: Source, out: Reporter) -> None:
        keyed = []
        for m in _KEYED_TYPE.finditer(src.tokens):
            digest = next((p.algorithm for p in _type_name(m.group(2))), None)
            kind = {"Hkdf": ("HKDF", _KDF), "pbkdf2_hmac": ("PBKDF2", _KDF)}
            algorithm, family = kind.get(m.group(1), ("HMAC", _MAC))
            out.add(src.line_of(m.start()), algorithm, family=family, digest=digest)
            keyed.append(m.span())
        for m in _TYPE_CALL.finditer(src.tokens):
            if not any(a <= m.start() < b for a, b in keyed):
                for parsed in _type_name(m.group(1)):
                    out.add(src.line_of(m.start()), parsed)
        for m in _QUALIFIED.finditer(src.tokens):
            crate = _CRATES[m.group(1)]
            if crate.algorithm == "ECDSA" and re.search("ecdh|diffie", m.group(2)):
                crate = Parsed("ECDH", _KEX, curve=crate.curve)
            signs = re.search("Signing|Verifying|Signature", m.group(2))
            use = _SIG if signs and crate.algorithm == "RSA" else None
            out.add(src.line_of(m.start()), crate, family=use)
        for m in _RANDOM.finditer(src.tokens):
            out.add(src.line_of(m.start()), "CHACHA20", note="as a random number generator")
        for m in _CRATE_CALL.finditer(src.tokens):
            out.add(src.line_of(m.start()), _CRATES[m.group(1)])

    @staticmethod
    def _openssl(src: Source, out: Reporter) -> None:
        for m in _OPENSSL.finditer(src.tokens):
            for parsed in parse(next(g for g in m.groups() if g)):
                out.add(src.line_of(m.start()), parsed)
        family, note = rsa_usage(src.tokens)
        for m in _RSA_GENERATE.finditer(src.tokens):
            size = src.integer(m.group(1), m.start()) if m.group(1) else None
            out.add(src.line_of(m.start()), "RSA", family=family, key_size=size, note=note)
        for m in _RSA_NEW.finditer(src.tokens):
            args = src.arguments(m.end() - 1)
            size = src.integer(args[1], m.start()) if len(args) > 1 else None
            out.add(src.line_of(m.start()), "RSA", family=family, key_size=size, note=note)
        for m in _EC_CURVE.finditer(src.tokens):
            for parsed in parse(m.group(1).replace("X9_62_", "")):
                out.add(src.line_of(m.start()), parsed)
        for m in _PKEY.finditer(src.tokens):
            for parsed in parse(m.group(1)):
                out.add(src.line_of(m.start()), parsed)

    @staticmethod
    def _tls(src: Source, out: Reporter) -> None:
        for m in _RUSTLS.finditer(src.tokens):
            kind, name = m.groups()
            if kind == "SignatureScheme":
                name = re.sub(r"_NISTP(\d+)", r"_P\1", name)
                found = _ring(name) if "_" in name else parse(name)
                found = [p for p in found if p.family == _SIG]
            elif kind in ("NamedGroup", "kx_group"):
                found = [
                    Parsed("ECDH", _KEX, curve=p.curve) if p.algorithm == "ECDSA" else p
                    for p in parse(name)
                ]
                found = [p for p in found if p.family == _KEX]
            else:
                found = parse(name.replace("TLS13_", "TLS_"))
            for parsed in found:
                out.add(src.line_of(m.start()), parsed)
        for m in _TLS_VERSION.finditer(src.tokens):
            raw = (m.group(1) or m.group(2)).replace("_", ".")
            raw = {"SSL3": "SSLv3", "TLS1": "TLSv1.0", "TLS12": "TLSv1.2", "TLS13": "TLSv1.3"}.get(
                raw, raw
            )
            for parsed in parse(raw):
                out.add(src.line_of(m.start()), parsed)
