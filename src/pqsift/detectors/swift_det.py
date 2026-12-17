"""Swift detector: CryptoKit, swift-crypto, CommonCrypto, Security.framework, CryptoSwift.

CryptoKit states the purpose in the API path: weak algorithms live under
``Insecure.``, and ``.Signing`` and ``.KeyAgreement`` are separate types.
Identifiers only: text in strings is data, not a call. MEDIUM confidence.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from pathlib import PurePath

from pqsift.core.models import CryptoAsset, Family
from pqsift.detectors.base import Detector, Reporter
from pqsift.detectors.source import Source
from pqsift.rules.names import Parsed, parse

_KDF, _SIG, _KEX, _HASH, _MAC = (
    Family.KDF, Family.SIGNATURE, Family.KEY_EXCHANGE, Family.HASH, Family.MAC,
)  # fmt: skip

_TOKENS: dict[str, Parsed] = {
    r"Insecure\.MD5\b": Parsed("MD5", _HASH),
    r"Insecure\.SHA1\b": Parsed("SHA-1", _HASH),
    r"AES\.GCM\b": Parsed("AES", mode="GCM"),
    r"AES\._CBC\b": Parsed("AES", mode="CBC"),
    r"ChaChaPoly\b": Parsed("CHACHA20"),
    r"Curve25519\.Signing\b": Parsed("EDDSA", _SIG, curve="Ed25519"),
    r"Curve25519\.KeyAgreement\b": Parsed("ECDH", _KEX, curve="X25519"),
    r"_RSA\.Signing\b": Parsed("RSA", _SIG),
    r"_RSA\.Encryption\b": Parsed("RSA", Family.ASYMMETRIC_CIPHER),
    r"XWingMLKEM768X25519\b": Parsed("X25519MLKEM768", _KEX, parameter_set="ML-KEM-768"),
    r"CC_MD5\b": Parsed("MD5", _HASH),
    r"CC_SHA1\b": Parsed("SHA-1", _HASH),
    r"CC_SHA256\b": Parsed("SHA-256", _HASH),
    r"CC_SHA384\b": Parsed("SHA-384", _HASH),
    r"CC_SHA512\b": Parsed("SHA-512", _HASH),
    r"kCCAlgorithmAES(?:128)?\b": Parsed("AES"),
    r"kCCAlgorithm3DES\b": Parsed("3DES"),
    r"kCCAlgorithmDES\b": Parsed("DES"),
    r"kCCAlgorithmRC4\b": Parsed("RC4"),
    r"kCCAlgorithmBlowfish\b": Parsed("BLOWFISH"),
    r"kCCOptionECBMode\b": Parsed("AES", mode="ECB"),
    r"(?:CCKeyDerivationPBKDF|kCCPBKDF2)\b": Parsed("PBKDF2", _KDF),
    r"kSecAttrKeyTypeRSA\b": Parsed("RSA"),
    r"kSecAttrKeyTypeEC(?:SECPrimeRandom)?\b": Parsed("ECDSA"),
}
_TOKEN = re.compile(
    r"(?<![\w.])(?:" + "|".join(f"(?P<t{i}>{p})" for i, p in enumerate(_TOKENS)) + ")"
)
_VALUES = list(_TOKENS.values())
#: not after ``.``, which would be an enumeration value or another type's member
_HASH_TYPE = re.compile(
    r"(?<![\w.])(SHA256|SHA384|SHA512|SHA3_256|SHA3_384|SHA3_512)\b(?!\s*+[:{])"
)
_NIST_CURVE = re.compile(r"(?<![\w.])P(256|384|521)\.(Signing|KeyAgreement)\b")
_POST_QUANTUM = re.compile(r"(?<![\w.])(MLKEM|MLDSA)(768|1024|65|87)\b")
_KEYED = re.compile(r"(?<![\w.])(HMAC|HKDF)\s*+<\s*+(?:Insecure\.)?(\w+)\s*+>")
_KEYED_OPEN = re.compile(r"(?<![\w.])(HMAC|HKDF)\s*+<")
_HMAC_CONSTANT = re.compile(r"\bkCCHmacAlg(MD5|SHA1|SHA256|SHA384|SHA512)\b")
#: SecKeyAlgorithm values: ``.rsaSignatureMessagePKCS1v15SHA256``
_SEC_KEY = re.compile(
    r"\.(rsaSignature|ecdsaSignature|rsaEncryption|eciesEncryption|ecdhKeyExchange)(\w*)"
)
_TLS = re.compile(r"\btls_protocol_version_t\.(TLSv1[0-3])\b|\.tlsProtocol(1[0-3]|1)\b")

_CRYPTOSWIFT = re.compile(r"^[ \t]*(?:@\w+\s+)?import\s+CryptoSwift\b", re.MULTILINE)
_CS_CIPHER = re.compile(r"(?<![\w.])(AES|Blowfish|ChaCha20|XChaCha20|Rabbit|RSA)\s*+\(")
_CS_MODE = re.compile(r"blockMode:\s*+\.?(ECB|CBC|CFB|OFB|CTR|GCM|CCM|PCBC)\b")
_CS_METHOD = re.compile(
    r"(?<!variant: )(?:\.|\bDigest\.)(md5|sha1|sha224|sha256|sha384|sha512|sha2|sha3)\s*+\(([^()\n]{0,60})\)?"
)
_CS_TYPE = re.compile(
    r"(?<![\w.])(MD5|SHA1|SHA2|SHA3|HMAC|HKDF|Scrypt|PBKDF2|PKCS5\.PBKDF[12])\s*+\("
)
#: ``variant: .sha384``, ``variant: .sha2(.sha256)``, ``variant: HMAC.Variant.sha1``
_CS_DIGEST = re.compile(r"variant:\s*+(?:\w*\.){0,3}(sha[23]\(\s*+\.)?(md5|sha\d+)\b")


class SwiftDetector(Detector):
    """Detector for Swift sources."""

    name = "swift"
    quick_check = True

    def applies_to(self, path: PurePath) -> bool:
        return path.suffix == ".swift"

    def detect(self, path: PurePath, content: str) -> Iterable[CryptoAsset]:
        src = Source(content, characters=False)
        out = Reporter(path, src.raw_lines, self.name)
        code = src.tokens
        for m in _TOKEN.finditer(code):
            out.add(src.line_of(m.start()), _VALUES[int(str(m.lastgroup)[1:])])
        for m in _NIST_CURVE.finditer(code):
            signing = m.group(2) == "Signing"
            algorithm, family = ("ECDSA", _SIG) if signing else ("ECDH", _KEX)
            out.add(src.line_of(m.start()), algorithm, family=family, curve=f"P-{m.group(1)}")
        for m in _POST_QUANTUM.finditer(code):
            for parsed in parse(m.group()):
                out.add(src.line_of(m.start()), parsed)
        keyed = self._keyed(src, out)
        for m in _HASH_TYPE.finditer(code):
            if not any(a <= m.start() < b for a, b in keyed):
                for parsed in parse(m.group(1)):
                    out.add(src.line_of(m.start()), parsed)
        for m in _SEC_KEY.finditer(code):
            self._sec_key(src.line_of(m.start()), m.group(1), m.group(2), out)
        for m in _TLS.finditer(code):
            digits = m.group(1)[-2:] if m.group(1) else {"1": "10"}.get(m.group(2), m.group(2))
            for parsed in parse(f"TLSv1.{digits[-1]}"):
                out.add(src.line_of(m.start()), parsed)
        if _CRYPTOSWIFT.search(code):
            self._cryptoswift(src, out)
        return out.assets

    @staticmethod
    def _keyed(src: Source, out: Reporter) -> list[tuple[int, int]]:
        spans = []
        for m in _KEYED.finditer(src.tokens):
            found = parse(m.group(2))
            digest = found[0].algorithm if found else None
            family = _MAC if m.group(1) == "HMAC" else _KDF
            out.add(src.line_of(m.start()), m.group(1), family=family, digest=digest)
            spans.append(m.span())
        for m in _KEYED_OPEN.finditer(src.tokens):
            family = _MAC if m.group(1) == "HMAC" else _KDF
            out.add(src.line_of(m.start()), m.group(1), family=family)
        for m in _HMAC_CONSTANT.finditer(src.tokens):
            digest = parse(m.group(1))[0].algorithm
            out.add(src.line_of(m.start()), "HMAC", family=_MAC, digest=digest)
        return spans

    @staticmethod
    def _sec_key(line: int, kind: str, rest: str, out: Reporter) -> None:
        found = re.search(r"SHA(\d+)", rest)
        digest = parse(f"sha{found.group(1)}")[0].algorithm if found else None
        algorithm, family = {
            "rsaSignature": ("RSA", _SIG),
            "ecdsaSignature": ("ECDSA", _SIG),
            "rsaEncryption": ("RSA", Family.ASYMMETRIC_CIPHER),
        }.get(kind, ("ECDH", _KEX))
        out.add(line, algorithm, family=family, digest=digest if family == _SIG else None)

    @staticmethod
    def _cryptoswift(src: Source, out: Reporter) -> None:
        for m in _CS_CIPHER.finditer(src.tokens):
            text = ", ".join(src.arguments(m.end() - 1))
            mode = _CS_MODE.search(text)
            size = re.search(r"keySize:\s*+(\d{3,5})\b", text)
            for parsed in parse(m.group(1).removeprefix("X")):
                out.add(
                    src.line_of(m.start()),
                    parsed,
                    mode=mode.group(1) if mode else None,
                    key_size=int(size.group(1)) if size and m.group(1) == "RSA" else None,
                )
        for m in _CS_METHOD.finditer(src.tokens):
            inner = re.search(r"\.(sha\d+)", m.group(2))
            name = m.group(1)
            if name == "sha2":
                name = inner.group(1) if inner else "sha256"
            if name == "sha3":
                name = f"sha3-{inner.group(1)[3:]}" if inner else "sha3-256"
            for parsed in parse(name):
                out.add(src.line_of(m.start(1)), parsed)
        for m in _CS_TYPE.finditer(src.tokens):
            text = ", ".join(src.arguments(m.end() - 1))
            variant = _CS_DIGEST.search(text)
            name = variant.group(2) if variant else None
            if variant and (variant.group(1) or "").startswith("sha3"):
                name = f"sha3-{variant.group(2)[3:]}"
            kind = m.group(1).split(".")[-1]
            line = src.line_of(m.start())
            if kind in ("MD5", "SHA1", "SHA2", "SHA3"):
                chosen = {
                    "SHA2": name or "sha256",
                    "SHA3": f"sha3-{name[3:]}" if name else "sha3-256",
                }.get(kind, kind)
                for parsed in parse(chosen):
                    out.add(line, parsed)
                continue
            digest = parse(name)[0].algorithm if name and parse(name) else None
            algorithm = {"PBKDF1": "PBKDF2", "Scrypt": "SCRYPT"}.get(kind, kind)
            out.add(line, algorithm, family=_MAC if kind == "HMAC" else _KDF, digest=digest)
