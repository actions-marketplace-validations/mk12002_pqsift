"""Reference facts about algorithms: strength in bits, object identifiers, functions.

Only values that follow from the algorithm and the parameters the scan saw are given;
``None`` means the call site does not show enough. Sources:

- classical strength: NIST SP 800-57 Part 1 Rev. 5, Tables 2 and 3. A size between two rows
  gets the lower row. FIPS 203/204/205 for the post-quantum sets;
- object identifiers: the NIST Computer Security Objects Register, RFC 5480, RFC 8017,
  RFC 8018, RFC 8410, RFC 4231, RFC 8619 and GM/T 0006.
"""

from __future__ import annotations

from pqsift.core.models import CryptoAsset, Family

_FACTORING_STRENGTH = ((15360, 256), (7680, 192), (3072, 128), (2048, 112), (1024, 80))
_FACTORING = frozenset({"RSA", "DH", "DSA", "ELGAMAL"})
_CURVE_STRENGTH = {
    "P-192": 80, "P-224": 112, "P-256": 128, "P-384": 192, "P-521": 256, "secp256k1": 128,
    "brainpoolP256r1": 128, "brainpoolP384r1": 192, "brainpoolP512r1": 256,
    "X25519": 128, "Ed25519": 128, "X448": 224, "Ed448": 224,
}  # fmt: skip
_STRENGTH = {
    "AES-128": 128, "AES-192": 192, "AES-256": 256, "3DES": 112, "DES": 56, "CHACHA20": 256,
    "SHA-224": 112, "SHA-256": 128, "SHA-384": 192, "SHA-512": 256, "SM3": 128, "SM4": 128,
    "ML-KEM-512": 128, "ML-KEM-768": 192, "ML-KEM-1024": 256,
    "ML-DSA-44": 128, "ML-DSA-65": 192, "ML-DSA-87": 256,
}  # fmt: skip

_NIST = "2.16.840.1.101.3.4"
_PKCS1 = "1.2.840.113549.1.1"
_ECDSA = "1.2.840.10045.4"
_AES_MODES = {"ECB": 1, "CBC": 2, "OFB": 3, "CFB": 4, "GCM": 6, "CCM": 7}
_AES_BASE = {"AES-128": 0, "AES-192": 20, "AES-256": 40}
_OIDS = {
    "SHA-1": "1.3.14.3.2.26", "SHA-224": f"{_NIST}.2.4", "SHA-256": f"{_NIST}.2.1",
    "SHA-384": f"{_NIST}.2.2", "SHA-512": f"{_NIST}.2.3", "MD5": "1.2.840.113549.2.5",
    "MD4": "1.2.840.113549.2.4", "MD2": "1.2.840.113549.2.2", "SM3": "1.2.156.10197.1.401",
    "RSA": f"{_PKCS1}.1", "DSA": "1.2.840.10040.4.1", "DH": "1.2.840.113549.1.3.1",
    "ECDSA": "1.2.840.10045.2.1", "ECDH": "1.3.132.1.12", "SM2": "1.2.156.10197.1.301",
    "RC4": "1.2.840.113549.3.4", "PBKDF2": "1.2.840.113549.1.5.12",
    "SCRYPT": "1.3.6.1.4.1.11591.4.11",
    "ML-KEM-512": f"{_NIST}.4.1", "ML-KEM-768": f"{_NIST}.4.2", "ML-KEM-1024": f"{_NIST}.4.3",
    "ML-DSA-44": f"{_NIST}.3.17", "ML-DSA-65": f"{_NIST}.3.18", "ML-DSA-87": f"{_NIST}.3.19",
    "Ed25519": "1.3.101.112", "Ed448": "1.3.101.113", "X25519": "1.3.101.110",
    "X448": "1.3.101.111",
}  # fmt: skip
_WITH_DIGEST = {
    ("RSA", "MD5"): f"{_PKCS1}.4", ("RSA", "SHA-1"): f"{_PKCS1}.5",
    ("RSA", "SHA-256"): f"{_PKCS1}.11", ("RSA", "SHA-384"): f"{_PKCS1}.12",
    ("RSA", "SHA-512"): f"{_PKCS1}.13", ("RSA", "SHA-224"): f"{_PKCS1}.14",
    ("ECDSA", "SHA-1"): f"{_ECDSA}.1", ("ECDSA", "SHA-224"): f"{_ECDSA}.3.1",
    ("ECDSA", "SHA-256"): f"{_ECDSA}.3.2", ("ECDSA", "SHA-384"): f"{_ECDSA}.3.3",
    ("ECDSA", "SHA-512"): f"{_ECDSA}.3.4",
    ("HMAC", "SHA-1"): "1.2.840.113549.2.7", ("HMAC", "SHA-224"): "1.2.840.113549.2.8",
    ("HMAC", "SHA-256"): "1.2.840.113549.2.9", ("HMAC", "SHA-384"): "1.2.840.113549.2.10",
    ("HMAC", "SHA-512"): "1.2.840.113549.2.11",
    ("HKDF", "SHA-256"): "1.2.840.113549.1.9.16.3.28",
    ("HKDF", "SHA-384"): "1.2.840.113549.1.9.16.3.29",
    ("HKDF", "SHA-512"): "1.2.840.113549.1.9.16.3.30",
}  # fmt: skip
#: signature OID -> the usual name of the signature algorithm
SIGNATURE_NAMES = {
    f"{_PKCS1}.4": "MD5withRSA", f"{_PKCS1}.5": "SHA1withRSA", f"{_PKCS1}.10": "RSASSA-PSS",
    f"{_PKCS1}.11": "SHA256withRSA", f"{_PKCS1}.12": "SHA384withRSA",
    f"{_PKCS1}.13": "SHA512withRSA", f"{_ECDSA}.1": "SHA1withECDSA",
    f"{_ECDSA}.3.2": "SHA256withECDSA", f"{_ECDSA}.3.3": "SHA384withECDSA",
    f"{_ECDSA}.3.4": "SHA512withECDSA", "1.2.840.10040.4.3": "SHA1withDSA",
    "1.3.101.112": "Ed25519", "1.3.101.113": "Ed448", f"{_NIST}.3.17": "ML-DSA-44",
    f"{_NIST}.3.18": "ML-DSA-65", f"{_NIST}.3.19": "ML-DSA-87",
}  # fmt: skip

_AUTHENTICATED = frozenset({"gcm", "ccm", "ocb", "eax", "siv"})
_FUNCTIONS = {
    Family.SYMMETRIC_CIPHER: ("keygen", "encrypt", "decrypt"),
    Family.ASYMMETRIC_CIPHER: ("keygen", "encrypt", "decrypt"),
    Family.SIGNATURE: ("keygen", "sign", "verify"),
    Family.KEY_EXCHANGE: ("keygen", "keyderive"),
    Family.HASH: ("digest",),
    Family.KDF: ("keyderive",),
    Family.MAC: ("keygen", "tag", "verify"),
    Family.RNG: ("generate",),
}
_KEMS = frozenset({"ML-KEM", "HQC", "FRODOKEM", "CLASSIC-MCELIECE"})


def classical_bits(asset: CryptoAsset) -> int | None:
    """Security strength in bits against classical attacks, where it is known."""
    if asset.curve in _CURVE_STRENGTH:
        return _CURVE_STRENGTH[asset.curve]
    if asset.algorithm in _FACTORING and asset.key_size:
        return next((bits for size, bits in _FACTORING_STRENGTH if asset.key_size >= size), None)
    return _STRENGTH.get(asset.parameter_set or "") or _STRENGTH.get(asset.algorithm)


def object_identifier(asset: CryptoAsset) -> str | None:
    """The OID of exactly this use, or None if the call site does not pin it down."""
    base = _AES_BASE.get(asset.algorithm)
    if base is not None:
        mode = _AES_MODES.get((asset.mode or "").upper())
        return f"{_NIST}.1.{base + mode}" if mode else None
    if asset.algorithm in {"3DES", "DES"}:
        known = {"3DES": "1.2.840.113549.3.7", "DES": "1.3.14.3.2.7"}
        return known[asset.algorithm] if (asset.mode or "").upper() == "CBC" else None
    if asset.digest and (asset.algorithm, asset.digest) in _WITH_DIGEST:
        return _WITH_DIGEST[asset.algorithm, asset.digest]
    if asset.algorithm in {"HMAC", "HKDF"}:
        return None  # the OID depends on the digest
    for name in (asset.parameter_set, asset.curve):
        if name in _OIDS:
            return _OIDS[name]
    return _OIDS.get(asset.algorithm)


def functions(asset: CryptoAsset, family: Family | None) -> tuple[str, ...]:
    """What the algorithm can do, in CycloneDX words. Not what the code calls."""
    if asset.algorithm in _KEMS:
        return ("keygen", "encapsulate", "decapsulate")
    known = _FUNCTIONS.get(family, ()) if family else ()
    if known and (asset.mode or "").lower() in _AUTHENTICATED:
        return (*known, "tag")
    return known
