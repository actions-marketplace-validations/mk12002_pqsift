"""C#/.NET detector: System.Security.Cryptography, JWT tokens and BouncyCastle.NET.

.NET names algorithms in type names (``MD5.Create()``, ``new AesGcm(key)``,
``RSA.Create(2048)``), so matching is on identifiers with comments and string
contents removed. MEDIUM confidence. Cipher mode and AES key size are property
assignments (``aes.Mode = CipherMode.ECB``), so they are attached per file,
with a note saying so.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from pathlib import PurePath

from pqsift.core.models import CryptoAsset, Family
from pqsift.detectors.base import Detector, Reporter, rsa_usage
from pqsift.detectors.source import Source
from pqsift.rules.names import Parsed, canonical_curve, canonical_digest, parse

_SIG, _KEX, _HASH, _MAC = Family.SIGNATURE, Family.KEY_EXCHANGE, Family.HASH, Family.MAC

TYPES: dict[str, Parsed] = {
    "MD5": Parsed("MD5", _HASH),
    "SHA1": Parsed("SHA-1", _HASH),
    "SHA256": Parsed("SHA-256", _HASH),
    "SHA384": Parsed("SHA-384", _HASH),
    "SHA512": Parsed("SHA-512", _HASH),
    "SHA3_256": Parsed("SHA-3", _HASH, parameter_set="SHA3-256"),
    "SHA3_384": Parsed("SHA-3", _HASH, parameter_set="SHA3-384"),
    "SHA3_512": Parsed("SHA-3", _HASH, parameter_set="SHA3-512"),
    "Aes": Parsed("AES"),
    "Rijndael": Parsed("AES"),
    "TripleDES": Parsed("3DES"),
    "DES": Parsed("DES"),
    "RC2": Parsed("RC2"),
    "RSA": Parsed("RSA"),
    "DSA": Parsed("DSA", _SIG),
    "ECDsa": Parsed("ECDSA", _SIG),
    "ECDiffieHellman": Parsed("ECDH", _KEX),
    "AesGcm": Parsed("AES", mode="GCM"),
    "AesCcm": Parsed("AES", mode="CCM"),
    "ChaCha20Poly1305": Parsed("CHACHA20", key_size=256),
    "HMACMD5": Parsed("HMAC", _MAC, digest="MD5"),
    "HMACSHA1": Parsed("HMAC", _MAC, digest="SHA-1"),
    "HMACSHA256": Parsed("HMAC", _MAC, digest="SHA-256"),
    "HMACSHA384": Parsed("HMAC", _MAC, digest="SHA-384"),
    "HMACSHA512": Parsed("HMAC", _MAC, digest="SHA-512"),
    "HKDF": Parsed("HKDF", Family.KDF),
    "Rfc2898DeriveBytes": Parsed("PBKDF2", Family.KDF),
    "MLKem": Parsed("ML-KEM", _KEX),
    "MLDsa": Parsed("ML-DSA", _SIG),
    "SlhDsa": Parsed("SLH-DSA", _SIG),
}
_NAMES = "|".join(sorted(TYPES, key=len, reverse=True))
_STATIC = re.compile(
    rf"\b({_NAMES})(?:CryptoServiceProvider|Managed|Cng|OpenSsl)?\s*+\.\s*+"
    r"(Create|HashData|HashDataAsync|TryHashData|Pbkdf2|GenerateKey|DeriveKey|Extract|Expand"
    r"|ImportFromPem|ImportSubjectPublicKeyInfo)\s*+\("
)
_NEW = re.compile(rf"\bnew\s+({_NAMES})(?:CryptoServiceProvider|Managed|Cng|OpenSsl)?\s*+\(")
_CIPHER_MODE = re.compile(r"\bCipherMode\.(ECB|CBC|CFB|OFB|CTS)\b")
_KEY_SIZE = re.compile(r"\.\s*+KeySize\s*+=\s*+([\w.]+)|\bKeySize\s*+=\s*+([\w.]+)")
_NAMED_CURVE = re.compile(r"\bNamedCurves\s*+\.\s*+(\w+)")
_HASH_NAME = re.compile(r"\bHashAlgorithmName\s*+\.\s*+(MD5|SHA1|SHA256|SHA384|SHA512|SHA3_\d+)\b")
#: APIs that take the hash as an argument
_HASH_TAKER = re.compile(
    r"\b(IncrementalHash\s*+\.\s*+Create(?:HMAC|Hash)|CryptographicOperations\s*+\.\s*+"
    r"(?:HashData|HmacData)(?:Async)?|KeyDerivation\s*+\.\s*+Pbkdf2)\s*+\("
)
_NEW_HASH_NAME = re.compile(r"\bnew\s+HashAlgorithmName\s*+\(")
_PRF = re.compile(r"\bKeyDerivationPrf\s*+\.\s*+HMAC(SHA\d+)")
#: ``Func<HashAlgorithm> f = MD5.Create;``
_METHOD_GROUP = re.compile(rf"\b({_NAMES})\s*+\.\s*+(?:Create|HashData|TryHashData)\b(?!\s*+[(.])")
_FRIENDLY_CURVE = re.compile(r"\bECCurve\s*+\.\s*+CreateFrom(?:FriendlyName|Value|OidValue)\s*+\(")
_PARAMETER_SET = re.compile(r"\b(?:MLKem|MLDsa|SlhDsa)Algorithm\s*+\.\s*+(\w+)")
_FROM_NAME = re.compile(
    r"\b(?:CryptoConfig|HashAlgorithm|SymmetricAlgorithm|AsymmetricAlgorithm|KeyedHashAlgorithm)"
    r"\s*+\.\s*+(?:CreateFromName|Create)\s*+\("
)
_TLS = re.compile(
    r"\bSslProtocols\s*+\.\s*+(Ssl2|Ssl3|Tls13|Tls12|Tls11|Tls)\b|\bSecurityProtocolType\s*+\.\s*+(Ssl3|Tls13|Tls12|Tls11|Tls)\b"
)
_TLS_NAMES = {
    "Ssl2": "SSLv2",
    "Ssl3": "SSLv3",
    "Tls": "TLSv1.0",
    "Tls11": "TLSv1.1",
    "Tls12": "TLSv1.2",
    "Tls13": "TLSv1.3",
}
_JWT = re.compile(
    r"\bSecurityAlgorithms\s*+\.\s*+(RsaSha(?:256|384|512)|RsaSsaPssSha(?:256|384|512)"
    r"|EcdsaSha(?:256|384|512)|HmacSha(?:256|384|512))"
)
_JOSE = re.compile(r"\bJw[se]Algorithm\s*+\.\s*+([A-Z][A-Z0-9_]+)\b")
_CERTIFICATE_KEY = re.compile(
    r"\.\s*+Get(RSA|ECDsa|DSA|ECDiffieHellman|MLDsa|MLKem)(?:Private|Public)Key\s*+\("
)
_BOUNCY = re.compile(r"^[ \t]*using\s+Org\.BouncyCastle\b", re.MULTILINE)

_MODE_SENSITIVE = {"AES", "3DES", "DES", "RC2"}
_HASH_STATEMENT_WINDOW = 240


class CSharpDetector(Detector):
    """Detector for C# sources using System.Security.Cryptography."""

    name = "csharp"
    quick_check = True
    learns_constants = True

    def applies_to(self, path: PurePath) -> bool:
        return path.suffix == ".cs"

    def detect(self, path: PurePath, content: str) -> Iterable[CryptoAsset]:
        src = Source(content, shared=self.shared)
        out = Reporter(path, src.raw_lines, self.name)
        seen: set[int] = set()
        for pattern in (_STATIC, _NEW):
            for m in pattern.finditer(src.tokens):
                if m.start() not in seen:
                    seen.add(m.start())
                    self._type(src, out, m)
        self._named(src, out)

        for m in _JOSE.finditer(src.tokens):
            for parsed in parse(m.group(1).replace("_", "-")):
                out.add(src.line_of(m.start()), parsed)
        for m in _CERTIFICATE_KEY.finditer(src.tokens):
            parsed = TYPES.get(m.group(1)) or parse(m.group(1))[0]
            out.add(src.line_of(m.start()), parsed, note="key taken from a certificate")

        bc = _BOUNCY.search(src.code)
        if bc:
            out.library(
                src.line_of(bc.end() - 1),
                "BouncyCastle.NET",
                "crypto provider imported; specific algorithms appear as their own findings",
            )
        return out.assets

    def _type(self, src: Source, out: Reporter, m: re.Match[str]) -> None:
        parsed = TYPES[m.group(1)]
        args = src.arguments(m.end() - 1)
        family, mode, curve = parsed.family, parsed.mode, parsed.curve
        size, digest, parameter_set = parsed.key_size, parsed.digest, parsed.parameter_set
        algorithm, notes = parsed.algorithm, []

        if algorithm == "RSA":
            size = src.integer(args[0], m.start()) if args else self._file_key_size(src)
            family, note = rsa_usage(src.tokens)
            notes.append(note)
        elif algorithm in ("ECDSA", "ECDH"):
            named = _NAMED_CURVE.search(" ".join(args))
            curve = canonical_curve(named.group(1)) if named else None
        elif algorithm in ("ML-KEM", "ML-DSA", "SLH-DSA"):
            named = _PARAMETER_SET.search(" ".join(args))
            for found in parse(named.group(1)) if named else []:
                parameter_set = found.parameter_set
        elif algorithm == "PBKDF2":
            named = _HASH_NAME.search(" ".join(args))
            # Without a hash argument the legacy constructor uses SHA-1.
            digest = canonical_digest(named.group(1)) if named else None
            if not named and not any("ash" in a for a in args):
                digest = "SHA-1"
                notes.append("no hash given: this constructor defaults to SHA-1")
        if algorithm in _MODE_SENSITIVE and mode is None:
            mode_match = _CIPHER_MODE.search(src.tokens)
            if mode_match:
                mode = mode_match.group(1)
                notes.append(f"mode from CipherMode.{mode} reference in the same file")
        if algorithm == "AES":
            bits = self._file_key_size(src)
            if bits in (128, 192, 256) and parsed.mode is None:
                algorithm, size = f"AES-{bits}", bits
                notes.append("key size from a KeySize assignment in the same file")
        out.add(
            src.line_of(m.start()),
            Parsed(algorithm, family, size, curve, mode, parameter_set, digest),
            note="; ".join(n for n in notes if n),
        )

    @staticmethod
    def _hash_takers(src: Source, out: Reporter) -> None:
        for m in _HASH_TAKER.finditer(src.tokens):
            text = ", ".join(src.arguments(m.end() - 1))
            named = _HASH_NAME.search(text) or _PRF.search(text)
            created = _NEW_HASH_NAME.search(text)
            names = [named.group(1)] if named else []
            if created:
                names = src.strings(text[created.end() :].split(")")[0], m.start())
            for parsed in parse(names[0]) if len(names) == 1 else []:
                digest = parsed.parameter_set or parsed.algorithm
                if "Pbkdf2" in m.group(1):
                    out.add(src.line_of(m.start()), "PBKDF2", family=Family.KDF, digest=digest)
                elif "Hm" in m.group(1) or "HMAC" in m.group(1):
                    out.add(src.line_of(m.start()), "HMAC", family=_MAC, digest=digest)
                else:
                    out.add(src.line_of(m.start()), parsed)
        for m in _NEW_HASH_NAME.finditer(src.code):
            args = src.arguments(m.end() - 1)
            for name in src.strings(args[0], m.start()) if args else []:
                for parsed in parse(name):
                    if parsed.family == _HASH:
                        out.add(src.line_of(m.start()), parsed)

    @staticmethod
    def _file_key_size(src: Source) -> int | None:
        sizes = {
            src.integer(m.group(1) or m.group(2), m.start()) for m in _KEY_SIZE.finditer(src.tokens)
        }
        return sizes.pop() if len(sizes) == 1 else None

    def _named(self, src: Source, out: Reporter) -> None:
        for m in _FROM_NAME.finditer(src.code):
            args = src.arguments(m.end() - 1)
            for name in src.strings(args[0], m.start()) if args else []:
                for parsed in parse(name.rsplit(".", 1)[-1]):
                    out.add(src.line_of(m.start()), parsed)
        for m in _METHOD_GROUP.finditer(src.tokens):
            note = "method handed over without being called here"
            out.add(src.line_of(m.start()), TYPES[m.group(1)], note=note)
        self._hash_takers(src, out)
        for m in _FRIENDLY_CURVE.finditer(src.code):
            args = src.arguments(m.end() - 1)
            for name in src.strings(args[0], m.start()) if args else []:
                curve = canonical_curve(name)
                if curve:
                    out.add(src.line_of(m.start()), "ECDSA", curve=curve)
        for m in _HASH_NAME.finditer(src.tokens):
            # Only weak digests handed to a signature are findings of their own.
            before = src.tokens[max(0, m.start() - _HASH_STATEMENT_WINDOW) : m.start()]
            statement = re.split(r"[;{}]", before)[-1]
            if re.search(r"Sign|Verify|CertificateRequest", statement):
                for parsed in parse(m.group(1)):
                    if parsed.algorithm in ("MD5", "SHA-1"):
                        out.add(src.line_of(m.start()), parsed, note="digest of a signature")
        for m in _TLS.finditer(src.tokens):
            for parsed in parse(_TLS_NAMES[m.group(1) or m.group(2)]):
                out.add(src.line_of(m.start()), parsed)
        for m in _JWT.finditer(src.tokens):
            name = m.group(1)
            algorithm = {"R": "RSA", "E": "ECDSA", "H": "HMAC"}[name[0]]
            out.add(
                src.line_of(m.start()),
                algorithm,
                family=_MAC if algorithm == "HMAC" else _SIG,
                digest=f"SHA-{name[-3:]}",
            )
