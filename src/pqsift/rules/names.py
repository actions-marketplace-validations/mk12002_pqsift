"""Turn any spelling of an algorithm into structured facts.

The same primitive is written a dozen ways: ``SHA256withRSA`` (JCA),
``RS256`` (JWT), ``rsa-sha2-256`` (SSH), ``ECDHE-RSA-AES128-GCM-SHA256``
(OpenSSL), ``aes-128-gcm`` (EVP/Node), ``RSA_2048`` (cloud KMS). Every
detector and the infrastructure scanner share this one parser, so a spelling
learned once is understood everywhere.

``parse()`` is strict: the *whole* string must be a recognized name. It
returns an empty list for anything else and never guesses.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, replace
from functools import lru_cache

from pqsift.core.models import Family
from pqsift.rules.algorithms import PQ_CANDIDATE, lookup


@dataclass(frozen=True)
class Parsed:
    """One algorithm named by a string, with every parameter the string states."""

    algorithm: str
    family: Family | None = None
    key_size: int | None = None
    curve: str | None = None
    mode: str | None = None
    parameter_set: str | None = None
    digest: str | None = None
    note: str = ""


_SIG, _KEX, _MAC = Family.SIGNATURE, Family.KEY_EXCHANGE, Family.MAC
_ENC, _KDF, _HASH = Family.ASYMMETRIC_CIPHER, Family.KDF, Family.HASH

_CURVES = {
    "p192": "P-192",
    "p224": "P-224",
    "p256": "P-256",
    "p384": "P-384",
    "p521": "P-521",
    "k256": "secp256k1",
}
_CURVE_ALIASES = {
    "secp192r1": "P-192",
    "prime192v1": "P-192",
    "secp224r1": "P-224",
    "secp256r1": "P-256",
    "prime256v1": "P-256",
    "x962prime256v1": "P-256",
    "secp384r1": "P-384",
    "secp521r1": "P-521",
    "secp256k1": "secp256k1",
    "nistp256": "P-256",
    "nistp384": "P-384",
    "nistp521": "P-521",
    "ecp256": "P-256",
    "ecp384": "P-384",
    "ecp521": "P-521",
    "eccnistp256": "P-256",
    "eccnistp384": "P-384",
    "eccnistp521": "P-521",
    "eccsecgp256k1": "secp256k1",
    "brainpoolp256r1": "brainpoolP256r1",
    "brainpoolp384r1": "brainpoolP384r1",
    "brainpoolp512r1": "brainpoolP512r1",
}

#: classical bit length of a curve, for the 112-bit floor check
CURVE_BITS = {"P-192": 192, "P-224": 224, "P-256": 256, "P-384": 384, "P-521": 521}

_JWT = {
    "rs": ("RSA", _SIG),
    "ps": ("RSA", _SIG),
    "hs": ("HMAC", _MAC),
}
_ES_CURVE = {"256": "P-256", "384": "P-384", "512": "P-521", "256k": "secp256k1"}

_MODP = {1: 768, 2: 1024, 5: 1536, 14: 2048, 15: 3072, 16: 4096, 17: 6144, 18: 8192}

_HYBRIDS = {
    "x25519mlkem768": "X25519MLKEM768",
    "mlkem768x25519": "X25519MLKEM768",
    "mlkem768x25519sha256": "X25519MLKEM768",
    "x25519kyber768": "X25519MLKEM768",
    "x25519kyber768draft00": "X25519MLKEM768",
    "secp256r1mlkem768": "SecP256r1MLKEM768",
    "p256mlkem768": "SecP256r1MLKEM768",
    "mlkem768nistp256sha256": "SecP256r1MLKEM768",
    "secp384r1mlkem1024": "SecP384r1MLKEM1024",
    "p384mlkem1024": "SecP384r1MLKEM1024",
    "mlkem1024nistp384sha384": "SecP384r1MLKEM1024",
    "sntrup761x25519": "sntrup761x25519",
    "sntrup761x25519sha512": "sntrup761x25519",
}
_HYBRID_SETS = {
    "X25519MLKEM768": "ML-KEM-768",
    "SecP256r1MLKEM768": "ML-KEM-768",
    "SecP384r1MLKEM1024": "ML-KEM-1024",
}
_HYBRIDS["xwing"] = "X25519MLKEM768"
_DRAFT = "pre-standard name: confirm the implementation follows the final FIPS"

_FLAT = {
    "3des": Parsed("3DES"),
    "des3": Parsed("3DES"),
    "desede3": Parsed("3DES"),
    "desede": Parsed("3DES"),
    "des3ede": Parsed("3DES"),
    "tripledes": Parsed("3DES"),
    "descbc3": Parsed("3DES", mode="CBC"),
    "des": Parsed("DES"),
    "rc4": Parsed("RC4"),
    "arc4": Parsed("RC4"),
    "arcfour": Parsed("RC4"),
    "arcfour128": Parsed("RC4"),
    "arcfour256": Parsed("RC4"),
    "bf": Parsed("BLOWFISH"),
    "blowfish": Parsed("BLOWFISH"),
    "rc2": Parsed("RC2"),
    "cast5": Parsed("CAST5"),
    "cast128": Parsed("CAST5"),
    "idea": Parsed("IDEA"),
    "seed": Parsed("SEED"),
    "chacha20": Parsed("CHACHA20", key_size=256),
    "chacha20poly1305": Parsed("CHACHA20", key_size=256, mode="POLY1305"),
    "xchacha20poly1305": Parsed("CHACHA20", key_size=256, mode="POLY1305"),
    "ed25519": Parsed("EDDSA", _SIG, curve="Ed25519"),
    "ed448": Parsed("EDDSA", _SIG, curve="Ed448"),
    "eddsa": Parsed("EDDSA", _SIG),
    "x25519": Parsed("ECDH", _KEX, curve="X25519"),
    "x448": Parsed("ECDH", _KEX, curve="X448"),
    "curve25519": Parsed("ECDH", _KEX, curve="X25519"),
    "curve25519sha256": Parsed("ECDH", _KEX, curve="X25519"),
    "ecdh": Parsed("ECDH", _KEX),
    "ecdhe": Parsed("ECDH", _KEX),
    "ecdhes": Parsed("ECDH", _KEX),
    "ecies": Parsed("ECDH", _KEX),
    "ecdsa": Parsed("ECDSA", _SIG),
    "ec": Parsed("ECDSA"),
    "ecc": Parsed("ECDSA"),
    "dsa": Parsed("DSA", _SIG),
    "sshdss": Parsed("DSA", _SIG, key_size=1024),
    "dh": Parsed("DH", _KEX),
    "dhe": Parsed("DH", _KEX),
    "diffiehellman": Parsed("DH", _KEX),
    "elgamal": Parsed("ELGAMAL", _ENC),
    "rsa": Parsed("RSA"),
    "rsaencryption": Parsed("RSA"),
    "rsaoaep": Parsed("RSA", _ENC),
    "rsaoaep256": Parsed("RSA", _ENC, digest="SHA-256"),
    "rsaes": Parsed("RSA", _ENC),
    "rsa15": Parsed("RSA", _ENC),
    "rsapss": Parsed("RSA", _SIG),
    "rsassapss": Parsed("RSA", _SIG),
    "rsassapkcs1v15": Parsed("RSA", _SIG),
    "sshrsa": Parsed("RSA", _SIG, digest="SHA-1"),
    "rsasha2256": Parsed("RSA", _SIG, digest="SHA-256"),
    "rsasha2512": Parsed("RSA", _SIG, digest="SHA-512"),
    "sshed25519": Parsed("EDDSA", _SIG, curve="Ed25519"),
    "argon2": Parsed("ARGON2", _KDF),
    "argon2id": Parsed("ARGON2", _KDF),
    "argon2i": Parsed("ARGON2", _KDF),
    "bcrypt": Parsed("BCRYPT", _KDF),
    "scrypt": Parsed("SCRYPT", _KDF),
    "pbkdf2": Parsed("PBKDF2", _KDF),
    "hkdf": Parsed("HKDF", _KDF),
    "hmac": Parsed("HMAC", _MAC),
    "hmacmd596": Parsed("HMAC", _MAC, digest="MD5"),
    "hmacsha196": Parsed("HMAC", _MAC, digest="SHA-1"),
    "falcon512": Parsed("FALCON", _SIG, parameter_set="FN-DSA-512"),
    "falcon1024": Parsed("FALCON", _SIG, parameter_set="FN-DSA-1024"),
    "fndsa512": Parsed("FALCON", _SIG, parameter_set="FN-DSA-512"),
    "fndsa1024": Parsed("FALCON", _SIG, parameter_set="FN-DSA-1024"),
    "lms": Parsed("LMS", _SIG),
    "hss": Parsed("LMS", _SIG),
    "hsslms": Parsed("LMS", _SIG),
    "xmss": Parsed("XMSS", _SIG),
    "xmssmt": Parsed("XMSS", _SIG),
    "tea": Parsed("TEA"),
    "xtea": Parsed("TEA"),
    "xxtea": Parsed("TEA"),
    "symmetricdefault": Parsed("AES-256", key_size=256, mode="GCM"),  # AWS KMS
    # DNSSEC algorithm mnemonics
    "rsamd5": Parsed("RSA", _SIG, digest="MD5"),
    "rsasha1": Parsed("RSA", _SIG, digest="SHA-1"),
    "rsasha1nsec3sha1": Parsed("RSA", _SIG, digest="SHA-1"),
    "nsec3rsasha1": Parsed("RSA", _SIG, digest="SHA-1"),
    "rsasha256": Parsed("RSA", _SIG, digest="SHA-256"),
    "rsasha512": Parsed("RSA", _SIG, digest="SHA-512"),
    "ecdsap256sha256": Parsed("ECDSA", _SIG, curve="P-256", digest="SHA-256"),
    "ecdsap384sha384": Parsed("ECDSA", _SIG, curve="P-384", digest="SHA-384"),
    # Kerberos encryption types
    "arcfourhmac": Parsed("RC4"),
    "arcfourhmacmd5": Parsed("RC4"),
    "rc4hmac": Parsed("RC4"),
    "descbccrc": Parsed("DES", mode="CBC"),
    "descbcmd5": Parsed("DES", mode="CBC"),
    "descbcmd4": Parsed("DES", mode="CBC"),
    "des3cbcsha1": Parsed("3DES", mode="CBC"),
    "des3cbcsha1kd": Parsed("3DES", mode="CBC"),
    "des3hmacsha1": Parsed("3DES", mode="CBC"),
    "aes128cts": Parsed("AES-128", key_size=128, mode="CTS"),
    "aes256cts": Parsed("AES-256", key_size=256, mode="CTS"),
    # HPKE key encapsulation (RFC 9180)
    "dhkemx25519hkdfsha256": Parsed("ECDH", _KEX, curve="X25519"),
    "dhkemp256hkdfsha256": Parsed("ECDH", _KEX, curve="P-256"),
    "dhkemp384hkdfsha384": Parsed("ECDH", _KEX, curve="P-384"),
}

_BLOCK = re.compile(
    r"^(?:id-?)?(aes|aria|camellia|sm4|seed|idea|cast5|bf|blowfish|rc2|des-ede3|des-ede|des|3des)"
    r"-?(128|192|256|40|64)?(?:-?(ecb|cbc|ctr|gcm|ccm|cfb|cfb8|cfb1|cfb128|ofb|xts|ocb|siv|gcm-siv"
    r"|wrap|kw|kwp|wrap-pad|cbc-hmac-sha1|cbc-hmac-sha256)(?:-?(?:8|12|16|64|96|128))?)?$"
)
_BLOCK_NAMES = {
    "bf": "BLOWFISH",
    "des-ede3": "3DES",
    "des-ede": "3DES",
    "cast5": "CAST5",
}
_HASH_NAME = re.compile(
    r"^(md2|md4|md5|sha-?1|sha|sha-?224|sha-?256|sha-?384|sha-?512|sha2-(?:224|256|384|512)"
    r"|sha-?512-(?:224|256)|sha3-?(?:224|256|384|512)|shake-?(?:128|256)|ripemd-?160|rmd160"
    r"|blake2[bs](?:-?\d+)?|blake3|sm3|keccak(?:-?\d+)?)$"
)
_PQ = re.compile(r"^(?:ml-?)?(kem|kyber|dsa|dilithium)-?(512|768|1024|44|65|87|2|3|5)$")
_SLH = re.compile(
    r"^(?:slh-?dsa|sphincs\+?)-?(?:(sha2|shake)-?(128|192|256)-?([sf])(?:-simple)?)?$"
)
_WITH = re.compile(
    r"^(?:id-?)?(?:(?P<h>md5|sha-?1|sha-?\d+|sha3-?\d+|sha512/256)-?with-?)"
    r"(?P<a>rsa(?:encryption|-?and-?mgf1|-?pss)?|ecdsa|dsa|ed25519)(?:in.*)?$"
)
_ALG_HASH = re.compile(r"^(rsa|ecdsa|dsa|rsa-pss|ecdsa-with|dsa-with)-(sha-?\d+|md5|sha3-\d+)$")
_KMS = re.compile(
    r"^(?:rsa-sign-pkcs1|rsa-sign-pss|rsa-decrypt-oaep|ec-sign)-(?:(\d{4})-|(p256|p384|secp256k1)-)"
    r"(sha\d+)$"
)


_STATEFUL = re.compile(
    r"^(?:hss[/-])?(?P<lms>lms|lmots|lm-ots)-sha(?:256|ke)-(?:m|n)(?P<n>24|32)-(?:h|w)(?P<h>\d+)$"
    r"|^xmss(?P<mt>mt|\^mt)?-(?:sha2|shake|shake256)-(?P<tree>\d+(?:/\d+)?)-(?P<bits>\d+)$"
)
_AES_REORDERED = re.compile(r"^aes-?(gcm|cbc|ctr|ccm|ecb|xts|siv|gcm-siv|kw)-?(128|192|256)$")
_KERBEROS_AES = re.compile(r"^aes(128|256)-cts-hmac-sha\d+-\d+$")
_SIZED_RSA = re.compile(
    r"^rsa-?(?P<pad>pss|oaep|pkcs1(?:-?v1-?5)?)?-?(?P<size>1024|2048|3072|4096|8192)(?:-(?P<h>sha-?\d+))?$"
)
_EC_ON_CURVE = re.compile(
    r"^(?P<a>ecdsa|ecdh|ec|ecc)-?(?P<c>(?:secp|prime|nistp?|p-?|brainpoolp)[a-z0-9]+?)(?:-(?P<h>sha-?\d+))?$"
)


def canonical_digest(name: str) -> str | None:
    """Canonical digest label, preserving the SHA-3 output size."""
    raw = name.strip().lower().replace("_", "-").replace("/", "-")
    if not _HASH_NAME.match(raw):
        return None
    sha3 = re.match(r"^sha3-?(224|256|384|512)$", raw)
    if sha3:
        return f"SHA3-{sha3.group(1)}"
    compact = raw.replace("-", "")
    if compact in ("sha512224", "sha512256"):
        return "SHA-512"
    info = lookup(raw) or lookup(compact)
    return info.name if info else None


def canonical_curve(name: str) -> str | None:
    """Canonical curve label (``P-256``) for any common spelling, or None."""
    key = re.sub(r"[^a-z0-9]", "", name.lower())
    key = key.removeprefix("nid").removeprefix("curve") if key != "curve25519" else key
    return _CURVES.get(key) or _CURVE_ALIASES.get(key)


def _hash(name: str) -> Parsed | None:
    digest = canonical_digest(name)
    if digest is None:
        return None
    if digest.startswith("SHA3-"):
        return Parsed("SHA-3", _HASH, parameter_set=digest)
    shake = re.match(r"^shake-?(\d+)$", name.lower())
    return Parsed(digest, _HASH, parameter_set=f"SHAKE{shake.group(1)}" if shake else None)


def _block(name: str) -> Parsed | None:
    m = _BLOCK.match(name)
    if not m:
        return None
    base, bits, mode = m.group(1), m.group(2), m.group(3)
    size = int(bits) if bits else None
    if mode:
        mode = {"kw": "KW", "wrap": "KW", "wrap-pad": "KWP"}.get(mode, mode.split("-hmac")[0])
        mode = re.sub(r"\d+$", "", mode.upper())
    if base == "aes":
        algorithm = f"AES-{size}" if size in (128, 192, 256) else "AES"
        return Parsed(algorithm, key_size=size, mode=mode)
    algorithm = _BLOCK_NAMES.get(base, base.upper())
    return Parsed(algorithm, key_size=size if base in ("aria", "camellia") else None, mode=mode)


def _post_quantum(name: str, compact: str) -> Parsed | None:
    hybrid = _HYBRIDS.get(compact)
    if hybrid:
        note = _DRAFT if "kyber" in compact else ""
        return Parsed(hybrid, _KEX, parameter_set=_HYBRID_SETS.get(hybrid), note=note)
    m = _PQ.match(name)
    if m:
        kind, size = m.group(1), m.group(2)
        if kind in ("kem", "kyber") and size in ("512", "768", "1024"):
            if kind == "kem" and not name.startswith("ml"):
                return None
            note = _DRAFT if kind == "kyber" else ""
            return Parsed("ML-KEM", _KEX, parameter_set=f"ML-KEM-{size}", note=note)
        if kind in ("dsa", "dilithium"):
            if kind == "dsa" and (not name.startswith("ml") or len(size) != 2):
                return None
            level = {"2": "44", "3": "65", "5": "87"}.get(size, size)
            if level in ("44", "65", "87"):
                note = _DRAFT if kind == "dilithium" else ""
                return Parsed("ML-DSA", _SIG, parameter_set=f"ML-DSA-{level}", note=note)
        return None
    if compact in ("mlkem", "kyber"):
        return Parsed("ML-KEM", _KEX, note=_DRAFT if compact == "kyber" else "")
    if compact in ("mldsa", "dilithium"):
        return Parsed("ML-DSA", _SIG, note=_DRAFT if compact == "dilithium" else "")
    m = _BROKEN_PQ.match(name)
    if m:
        if m.group(1):
            return Parsed("SIKE", _KEX, parameter_set=name.upper())
        return Parsed((m.group(2) or m.group(3)).upper(), _SIG, parameter_set=name.upper())
    m = _SLH.match(name)
    if m:
        pset = None
        if m.group(1):
            pset = f"SLH-DSA-{m.group(1).upper()}-{m.group(2)}{m.group(3)}"
        return Parsed("SLH-DSA", _SIG, parameter_set=pset, note=_DRAFT if "sphincs" in name else "")
    return None


_BROKEN_PQ = re.compile(
    r"^(?:(sike|sidh)(?:-?p?\d{3})?(?:-compressed)?"
    r"|(rainbow)-?(?:i{1,3}|v|iiic|vc)[a-c]?(?:-(?:classic|circumzenithal|cyclic|compressed).*)?"
    r"|(?:blue-?|red-?)?(gemss)-?\d{3})$"
)
#: prefixes of liboqs names whose full spelling ``parse`` does not list
_LIBOQS_PREFIXES = (
    ("kyber", "ML-KEM"),
    ("ml-kem", "ML-KEM"),
    ("dilithium", "ML-DSA"),
    ("ml-dsa", "ML-DSA"),
    ("sphincs", "SLH-DSA"),
    ("slh-dsa", "SLH-DSA"),
    ("falcon", "FALCON"),
    ("hqc", "HQC"),
    ("frodokem", "FRODOKEM"),
    ("classic-mceliece", "CLASSIC-MCELIECE"),
    ("xmss", "XMSS"),
    ("lms", "LMS"),
)


def parse_post_quantum(raw: str, family: Family) -> list[Parsed]:
    """Names given to a post-quantum library such as liboqs.

    The caller knows the string names a post-quantum algorithm, so one that is
    not recognized is reported as an unproven candidate instead of ignored.
    """
    found = parse(raw)
    name = raw.strip().replace("_", "-")
    if found or not re.fullmatch(r"[A-Za-z][A-Za-z0-9.+-]{1,60}", name):
        return found
    if name.lower().startswith("rainbow"):
        return [Parsed("RAINBOW", _SIG, parameter_set=name)]
    for prefix, algorithm in _LIBOQS_PREFIXES:
        if name.lower().startswith(prefix):
            return [Parsed(algorithm, family, parameter_set=name)]
    return [Parsed(PQ_CANDIDATE, family, parameter_set=name)]


def _composed(name: str) -> Parsed | None:
    """Names that spell out size, curve or tree: ``RSA-PSS-3072``, ``LMS_SHA256_M32_H10``."""
    m = _STATEFUL.match(name)
    if m:
        algorithm = "LMS" if m.group("lms") else "XMSS"
        return Parsed(algorithm, _SIG, parameter_set=name.upper())
    m = _AES_REORDERED.match(name)
    if m:
        return Parsed(f"AES-{m.group(2)}", key_size=int(m.group(2)), mode=m.group(1).upper())
    m = _KERBEROS_AES.match(name)
    if m:
        return Parsed(f"AES-{m.group(1)}", key_size=int(m.group(1)), mode="CTS")
    m = _SIZED_RSA.match(name)
    if m:
        padding = m.group("pad") or ""
        family = _ENC if padding == "oaep" else _SIG if padding or m.group("h") else None
        digest = canonical_digest(m.group("h")) if m.group("h") else None
        return Parsed("RSA", family, key_size=int(m.group("size")), digest=digest)
    m = _EC_ON_CURVE.match(name)
    curve = canonical_curve(m.group("c")) if m else None
    if m and curve:
        digest = canonical_digest(m.group("h")) if m.group("h") else None
        if m.group("a") == "ecdh":
            return Parsed("ECDH", _KEX, curve=curve)
        return Parsed("ECDSA", _SIG if digest else None, curve=curve, digest=digest)
    return None


def _key_exchange(name: str, compact: str) -> Parsed | None:
    m = re.match(r"^(?:diffie-hellman-group|modp-?group|modp|dh-?group-?)(\d+)(?:-sha\d+)?$", name)
    if m:
        number = int(m.group(1))
        size = number if number >= 512 else _MODP.get(number)
        if name.startswith("diffie-hellman-group1-"):
            size = 1024  # SSH calls Oakley group 2 "group1" (RFC 4253)
        return Parsed("DH", _KEX, key_size=size) if size else None
    m = re.match(r"^(?:ffdhe|rfc7919-?ffdhe|dh-?)(\d{4})$", name)
    if m:
        return Parsed("DH", _KEX, key_size=int(m.group(1)))
    if name.startswith("diffie-hellman-group-exchange"):
        return Parsed("DH", _KEX)
    m = re.match(r"^ecdh-sha2-(nistp\d+)$", name)
    if m:
        return Parsed("ECDH", _KEX, curve=canonical_curve(m.group(1)))
    if compact.startswith("ecdhes") and name.startswith("ecdh-es-a"):
        return Parsed("ECDH", _KEX)
    return None


def _signature(name: str) -> list[Parsed]:
    m = _WITH.match(name)
    if m:
        target, digest = m.group("a"), canonical_digest(m.group("h"))
        algorithm = {"ecdsa": "ECDSA", "dsa": "DSA", "ed25519": "EDDSA"}.get(target, "RSA")
        return [Parsed(algorithm, _SIG, digest=digest)]
    m = _ALG_HASH.match(name)
    if m:
        algorithm = m.group(1).split("-")[0].upper()
        return [Parsed(algorithm, _SIG, digest=canonical_digest(m.group(2)))]
    m = re.match(r"^ecdsa-sha2-(nistp\d+)$", name)
    if m:
        return [Parsed("ECDSA", _SIG, curve=canonical_curve(m.group(1)))]
    m = _KMS.match(name)
    if m:
        digest = canonical_digest(m.group(3))
        if m.group(1):
            family = _ENC if "decrypt" in name else _SIG
            return [Parsed("RSA", family, key_size=int(m.group(1)), digest=digest)]
        return [Parsed("ECDSA", _SIG, curve=canonical_curve(m.group(2)), digest=digest)]
    return []


def _jose(name: str) -> Parsed | None:
    m = re.match(r"^(rs|ps|hs)(256|384|512)$", name)
    if m:
        algorithm, family = _JWT[m.group(1)]
        return Parsed(algorithm, family, digest=f"SHA-{m.group(2)}")
    m = re.match(r"^es(256k?|384|512)$", name)
    if m:
        return Parsed("ECDSA", _SIG, curve=_ES_CURVE[m.group(1)])
    m = re.match(r"^a(128|192|256)(gcm|kw|gcmkw|cbc-hs\d+)$", name)
    if m:
        mode = m.group(2)[:3].upper() if m.group(2) != "kw" else "KW"
        return Parsed(f"AES-{m.group(1)}", key_size=int(m.group(1)), mode=mode)
    return None


def _mac_or_kdf(name: str) -> Parsed | None:
    m = re.match(r"^pbkdf2-?(?:with-?)?(?:hmac-?)?(md5|sha\d*-?\d*)?(?:and.*)?$", name)
    if m:
        return Parsed("PBKDF2", _KDF, digest=canonical_digest(m.group(1)) if m.group(1) else None)
    m = re.match(r"^hmac-?(?:with-?)?(md5|sha-?1|sha2?-?\d+|sha3-?\d+|ripemd160)(?:-\d+)?$", name)
    if m:
        return Parsed("HMAC", _MAC, digest=canonical_digest(m.group(1)))
    m = re.match(r"^hkdf-(sha-?\d+)$", name)
    if m:
        return Parsed("HKDF", _KDF, digest=canonical_digest(m.group(1)))
    return None


_SUITE_CIPHERS = [
    (r"AES(128|256)-GCM-(SHA\d+)", r"AES_\1_GCM_\2"),
    (r"AES(128|256)-CCM8", r"AES_\1_CCM_8"),
    (r"AES(128|256)-CCM", r"AES_\1_CCM"),
    (r"AES(128|256)-(SHA\d*)", r"AES_\1_CBC_\2"),
    (r"CAMELLIA(128|256)-(SHA\d*)", r"CAMELLIA_\1_CBC_\2"),
    (r"CHACHA20-POLY1305(?:-SHA256)?", r"CHACHA20_POLY1305_SHA256"),
    (r"(?:DES-CBC3|3DES-EDE-CBC)-SHA", r"3DES_EDE_CBC_SHA"),
    (r"DES-CBC-SHA", r"DES_CBC_SHA"),
    (r"RC4-(SHA|MD5)", r"RC4_128_\1"),
    (r"NULL-(SHA\d*|MD5)", r"NULL_\1"),
    (r"(?:SEED|IDEA-CBC)-SHA", r"SEED_CBC_SHA"),
]
_SUITE_PREFIX = re.compile(
    r"^(?:(EXP)-)?(?:(ECDHE|DHE|EDH|ECDH|ADH|AECDH|DH|PSK|SRP)(?:-(RSA|ECDSA|DSS|PSK))?-)?(.+)$"
)


def suite_name(token: str) -> str | None:
    """IANA name of a TLS cipher suite given its IANA or OpenSSL spelling."""
    upper = token.strip().upper()
    iana = upper.replace("-", "_")
    if iana.startswith("TLS_") and lookup(iana):
        return iana
    m = _SUITE_PREFIX.match(upper)
    if not m:
        return None
    export, exchange, auth, cipher = m.groups()
    for pattern, replacement in _SUITE_CIPHERS:
        if re.fullmatch(pattern, cipher):
            body = re.sub(pattern, replacement, cipher)
            break
    else:
        return None
    if exchange in ("ADH", "AECDH"):
        left = "DH_ANON" if exchange == "ADH" else "ECDH_ANON"
    elif exchange is None:
        if cipher.startswith("CHACHA20"):
            return None  # the bare AEAD name, not a suite
        left = "RSA"
    else:
        left = "_".join(p for p in (exchange.replace("EDH", "DHE"), auth) if p)
        if left in ("ECDHE", "DHE"):
            left += "_RSA"
    if export:
        left += "_EXPORT"
    return f"TLS_{left}_WITH_{body}"


@lru_cache(maxsize=4096)
def _parse(raw: str) -> tuple[Parsed, ...]:
    name = raw.strip().strip("\"'").lower().replace("_", "-")
    if not name or len(name) > 80 or not re.match(r"^[a-z0-9]", name):
        return ()
    name = re.sub(r"@(?:openssh|libssh|lysator|ssh)\.[a-z.]+$", "", name)
    name = re.sub(r"^hmac-(.*)-etm$", r"hmac-\1", name)
    if name in ("hss/lms", "hss-lms"):
        return (Parsed("LMS", _SIG),)
    if "/" in name and not name.startswith(("sha", "xmss")):
        return _transformation(raw.strip())
    compact = re.sub(r"[^a-z0-9]", "", name)

    if name.startswith("tls-") or name.count("-") >= 1:
        suite = suite_name(name)
        if (
            suite
            and not name.startswith(("aes", "des-ede", "des-cbc-"))
            or (suite and re.search(r"-sha\d*$", name))
        ):
            return (Parsed(suite, Family.PROTOCOL),)

    pq = _post_quantum(name, compact)
    if pq:
        return (pq,)
    flat = _FLAT.get(compact)
    if flat:
        return (flat,)
    composed = _composed(name)
    if composed:
        return (composed,)
    signatures = _signature(name)
    if signatures:
        return tuple(signatures)
    for attempt in (_jose(name), _key_exchange(name, compact), _mac_or_kdf(name), _block(name)):
        if attempt:
            return (attempt,)
    digest = _hash(name)
    if digest:
        return (digest,)
    curve = canonical_curve(name)
    if curve:
        return (Parsed("ECDSA", curve=curve),)
    m = re.match(r"^rsa-?(\d{3,5})$", name)
    if m and int(m.group(1)) % 8 == 0:
        return (Parsed("RSA", key_size=int(m.group(1))),)
    info = lookup(name)
    # "rainbow" alone is far more often a table or a color than the signature scheme
    if info is not None and info.name not in ("RAINBOW", PQ_CANDIDATE):
        return (Parsed(info.name, info.family),)
    return ()


def _transformation(spec: str) -> tuple[Parsed, ...]:
    """JCA transformation: ``AES/GCM/NoPadding``, ``RSA/ECB/OAEP...``."""
    parts = spec.split("/")
    base = _parse(parts[0])
    if not base:
        return ()
    parsed = base[0]
    mode = parts[1].strip().upper() if len(parts) > 1 else None
    if parsed.algorithm == "RSA":
        # "ECB" here is JCA naming filler: RSA has no block mode.
        padding = parts[2] if len(parts) > 2 else ""
        note = f"RSA padding: {padding}" if padding else ""
        return (replace(parsed, family=_ENC, mode=None, note=note),)
    if not mode or mode == "NONE":
        return (parsed,)
    return (replace(parsed, mode=re.sub(r"\d+$", "", mode)),)


def parse(raw: str) -> list[Parsed]:
    """Every algorithm named by ``raw`` (usually one); empty when unrecognized."""
    return list(_parse(raw)) if isinstance(raw, str) else []
