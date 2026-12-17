"""Java/Kotlin/Scala detector: JCA/JCE, BouncyCastle, JWT libraries and JSSE.

JCA selects algorithms through string arguments to ``getInstance``. The
argument is resolved through constants, maps, enums and wrapper methods in the
same file, and the key size or curve is read from the matching
``initialize``/``init`` call. Matches are MEDIUM confidence: the call is real,
but text matching cannot prove the surrounding context.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from pathlib import PurePath

from lattice.core.models import Confidence, CryptoAsset, Family
from lattice.detectors.base import Detector, Reporter, rsa_usage
from lattice.detectors.source import Source
from lattice.rules.names import Parsed, canonical_curve, parse

#: JCA factory -> the usage family that call site pins (None: the name decides)
_FACTORIES: dict[str, Family | None] = {
    "Cipher": None,
    "MessageDigest": Family.HASH,
    "KeyPairGenerator": None,
    "KeyGenerator": None,
    "Signature": Family.SIGNATURE,
    "KeyAgreement": Family.KEY_EXCHANGE,
    "KEM": Family.KEY_EXCHANGE,
    "Mac": Family.MAC,
    "SecretKeyFactory": None,
    "KeyFactory": None,
    "AlgorithmParameterGenerator": None,
    "SSLContext": Family.PROTOCOL,
}
_GET_INSTANCE = re.compile(r"\b(" + "|".join(_FACTORIES) + r")\s*\.\s*getInstance\s*\(")
_BOUNCYCASTLE_IMPORT = re.compile(r"^\s*import\s+org\.bouncycastle\.", re.MULTILINE)
_BC_CLASS = re.compile(
    r"\b(?:new\s+)?(RSA|AES|DES|DESede|RC4|RC2|Blowfish|IDEA|CAST5|SEED|SM4|Camellia|ChaCha20Poly1305"
    r"|ChaCha|MD2|MD4|MD5|SHA1|SHA224|SHA256|SHA384|SHA512|SHA3|RIPEMD160|SM3|ECDSA|DSA|Ed25519"
    r"|Ed448|X25519|X448|ECDH|DH|MLKEM|MLDSA|SLHDSA|Kyber|Dilithium|SPHINCSPlus|LMS|HSS|XMSS)"
    r"(?:Light|Fast)?(?:Engine|Digest|Signer|KeyPairGenerator|KeyGenerator|Agreement|BasicAgreement"
    r"|KEMGenerator)\s*\("
)
_ENUM_ALGORITHM = re.compile(
    r"\b(?:SignatureAlgorithm|JWSAlgorithm|JWEAlgorithm|EncryptionMethod|Jwts\.SIG|Jwts\.ENC|Jwts\.KEY"
    r"|NamedParameterSpec|MLKEMParameterSpec|MLDSAParameterSpec|SLHDSAParameterSpec"
    r"|KyberParameterSpec|DilithiumParameterSpec)\s*\.\s*(\w+)"
)
_AUTH0 = re.compile(r"\bAlgorithm\s*\.\s*(RSA|ECDSA|HMAC)(256|384|512)\s*\(")
_HELPER_HASH = re.compile(
    r"\b(?:DigestUtils\s*\.\s*(md2|md5|sha1|sha256|sha384|sha512|sha)(?:Hex|AsHex|Digest\w*)?"
    r"|Hashing\s*\.\s*(md5|sha1|sha256|sha384|sha512))\s*\("
)
_TLS_SETTERS = re.compile(
    r"\b(setEnabledProtocols|setProtocols|setEnabledCipherSuites|setCipherSuites|setNamedGroups"
    r"|protocols|ciphers)\s*\("
)
_TLS_ENUM = re.compile(r"\bTlsVersion\s*\.\s*(TLS_1_[0-3]|SSL_3_0)\b")
_STRING = re.compile(r"\"([^\"\n]{2,120})\"")
_CURVE_SPEC = re.compile(r"\b(?:ECGenParameterSpec|ECNamedCurveTable\.getParameterSpec)\s*\(")


class JavaDetector(Detector):
    """Detector for Java, Kotlin and Scala sources using the JCA."""

    name = "java"
    learns_constants = True

    def applies_to(self, path: PurePath) -> bool:
        return path.suffix in (".java", ".kt", ".kts", ".scala")

    def detect(self, path: PurePath, content: str) -> Iterable[CryptoAsset]:
        src = Source(content, shared=self.shared)
        out = Reporter(path, src.raw_lines, self.name)
        self._factories(src, out)
        self._libraries(src, out)
        self._tls(src, out)

        bc = _BOUNCYCASTLE_IMPORT.search(src.code)
        if bc:
            out.library(
                src.line_of(bc.end() - 1),
                "BouncyCastle",
                "crypto provider imported; specific algorithms appear as their own findings",
            )
        return out.assets

    # -- JCA ----------------------------------------------------------------

    def _factories(self, src: Source, out: Reporter) -> None:
        calls = []
        key_sizes: dict[str, set[int]] = {}
        for m in _GET_INSTANCE.finditer(src.code):
            args = src.arguments(m.end() - 1)
            if not args:
                continue
            specs = src.strings(args[0], m.start())
            size, curve = self._parameters(src, m.start())
            for spec in specs:
                for parsed in parse(spec):
                    calls.append((m, spec, parsed, size, curve, len(specs) > 1))
                    if m.group(1) == "KeyGenerator" and size:
                        key_sizes.setdefault(parsed.algorithm, set()).add(size)

        rsa_family, rsa_note = rsa_usage(src.code)
        for m, spec, parsed, size, curve, ambiguous in calls:
            factory = m.group(1)
            family = _FACTORIES[factory] or parsed.family
            notes = []
            mode = parsed.mode
            if factory == "SSLContext" and parsed.family != Family.PROTOCOL:
                continue
            if (
                factory == "Cipher"
                and "/" not in spec
                and parsed.algorithm in ("AES", "3DES", "DES")
            ):
                mode = "ECB"
                notes.append("no mode given: the JCA default is ECB")
            if factory == "Cipher" and size is None:
                generated = key_sizes.get(parsed.algorithm, set())
                if len(generated) == 1:
                    size = next(iter(generated))
                    notes.append("key size from the KeyGenerator in the same file")
            if parsed.algorithm == "RSA" and factory in ("KeyPairGenerator", "KeyFactory"):
                family = family or rsa_family
                if rsa_note and family == rsa_family:
                    notes.append(rsa_note)
            if factory == "KeyPairGenerator" and parsed.algorithm in ("DSA", "ECDSA"):
                family = Family.SIGNATURE
            if factory == "KeyFactory" and parsed.algorithm == "ECDSA":
                family = None
            algorithm = parsed.algorithm
            if algorithm == "AES" and size in (128, 192, 256):
                algorithm = f"AES-{size}"
            out.add(
                src.line_of(m.start()),
                Parsed(
                    algorithm,
                    family,
                    size or parsed.key_size,
                    curve or parsed.curve,
                    mode,
                    parsed.parameter_set,
                    parsed.digest,
                    parsed.note,
                ),
                note="; ".join(notes),
                confidence=Confidence.LOW if ambiguous else None,
            )

    def _parameters(self, src: Source, offset: int) -> tuple[int | None, str | None]:
        """Key size and curve from the generator's ``initialize``/``init`` call."""
        variable = src.assigned_to(offset)
        if not variable:
            return None, None
        call = re.compile(rf"\b{re.escape(variable)}\s*\.\s*(?:initialize|init)\s*\(").search(
            src.code, offset
        )
        if not call:
            return None, None
        args = src.arguments(call.end() - 1)
        if not args:
            return None, None
        size = src.integer(args[0], call.start())
        if size is not None:
            return (size, None) if 40 <= size <= 16384 else (None, None)
        spec = _CURVE_SPEC.search(args[0])
        if spec:
            inner = args[0][spec.end() :].rsplit(")", 1)[0]
            for name in src.strings(inner, call.start()):
                curve = canonical_curve(name)
                if curve:
                    return None, curve
        return None, None

    # -- other libraries ----------------------------------------------------

    def _libraries(self, src: Source, out: Reporter) -> None:
        for m in _BC_CLASS.finditer(src.tokens):
            for parsed in parse(m.group(1).replace("SPHINCSPlus", "sphincs")):
                out.add(src.line_of(m.start()), parsed, note="BouncyCastle lightweight API")
        for m in _ENUM_ALGORITHM.finditer(src.tokens):
            for parsed in parse(m.group(1)):
                out.add(src.line_of(m.start()), parsed)
        for m in _AUTH0.finditer(src.tokens):
            family = Family.MAC if m.group(1) == "HMAC" else Family.SIGNATURE
            out.add(src.line_of(m.start()), m.group(1), family=family, digest=f"SHA-{m.group(2)}")
        for m in _HELPER_HASH.finditer(src.tokens):
            for parsed in parse(m.group(1) or m.group(2)):
                out.add(src.line_of(m.start()), parsed)

    def _tls(self, src: Source, out: Reporter) -> None:
        for m in _TLS_ENUM.finditer(src.tokens):
            name = m.group(1).replace("TLS_1_", "TLSv1.").replace("SSL_3_0", "SSLv3")
            for parsed in parse(name):
                out.add(src.line_of(m.start()), parsed)
        for m in _TLS_SETTERS.finditer(src.code):
            for argument in src.arguments(m.end() - 1):
                values = _STRING.findall(argument) or src.strings(argument, m.start())
                for value in values:
                    for parsed in parse(value):
                        if parsed.family in (Family.PROTOCOL, Family.KEY_EXCHANGE):
                            out.add(src.line_of(m.start()), parsed)
