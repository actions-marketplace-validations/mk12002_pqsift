"""Go detector: crypto/* and golang.org/x/crypto/* calls, with import fallback.

Go rejects unused imports, so importing ``crypto/md5`` is near-certain use:
HIGH confidence. Each call into a crypto package is reported where it happens,
with its key size, curve and digest; a package that is imported but whose call
could not be recognized is still reported at its import line.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from pathlib import PurePath

from pqsift.core.models import Confidence, CryptoAsset, Family
from pqsift.detectors.base import Detector, Reporter, rsa_usage
from pqsift.detectors.source import Source
from pqsift.rules.names import Parsed, parse

_SIG, _KEX = Family.SIGNATURE, Family.KEY_EXCHANGE

#: import path -> (algorithm, usage family, functions that use it)
_PACKAGES: dict[str, tuple[str, Family | None, str]] = {
    "crypto/md5": ("MD5", Family.HASH, "New|Sum"),
    "crypto/sha1": ("SHA-1", Family.HASH, "New|Sum"),
    "crypto/sha256": ("SHA-256", Family.HASH, "New|Sum256|New224|Sum224"),
    "crypto/sha512": ("SHA-512", Family.HASH, r"New|Sum512|New384|Sum384|New512_256|Sum512_256"),
    "crypto/sha3": ("SHA-3", Family.HASH, r"New\d+|Sum\d+|NewSHAKE\d+|SumSHAKE\d+"),
    "crypto/rsa": (
        "RSA",
        None,
        "GenerateKey|GenerateMultiPrimeKey|EncryptOAEP|EncryptPKCS1v15|DecryptOAEP"
        "|DecryptPKCS1v15|SignPKCS1v15|SignPSS|VerifyPKCS1v15|VerifyPSS",
    ),
    "crypto/dsa": ("DSA", _SIG, "GenerateParameters|GenerateKey|Sign|Verify"),
    "crypto/ecdsa": ("ECDSA", _SIG, "GenerateKey|Sign|SignASN1|Verify|VerifyASN1"),
    "crypto/ed25519": ("EDDSA", _SIG, "GenerateKey|NewKeyFromSeed|Sign|Verify"),
    "crypto/ecdh": ("ECDH", _KEX, "X25519|P256|P384|P521"),
    "crypto/mlkem": (
        "ML-KEM",
        _KEX,
        r"GenerateKey\d+|NewEncapsulationKey\d+|NewDecapsulationKey\d+",
    ),
    "crypto/mldsa": ("ML-DSA", _SIG, r"GenerateKey\w*|MLDSA\d+|Sign|Verify"),
    "crypto/aes": ("AES", None, "NewCipher"),
    "crypto/des": ("DES", None, "NewCipher|NewTripleDESCipher"),
    "crypto/rc4": ("RC4", None, "NewCipher"),
    "crypto/hmac": ("HMAC", Family.MAC, "New"),
    "crypto/pbkdf2": ("PBKDF2", Family.KDF, "Key"),
    "crypto/hkdf": ("HKDF", Family.KDF, "Key|Extract|Expand"),
    "golang.org/x/crypto/chacha20poly1305": ("CHACHA20", None, "New|NewX"),
    "golang.org/x/crypto/chacha20": ("CHACHA20", None, "NewUnauthenticatedCipher"),
    "golang.org/x/crypto/argon2": ("ARGON2", Family.KDF, "IDKey|Key"),
    "golang.org/x/crypto/bcrypt": (
        "BCRYPT",
        Family.KDF,
        "GenerateFromPassword|CompareHashAndPassword",
    ),
    "golang.org/x/crypto/scrypt": ("SCRYPT", Family.KDF, "Key"),
    "golang.org/x/crypto/pbkdf2": ("PBKDF2", Family.KDF, "Key"),
    "golang.org/x/crypto/hkdf": ("HKDF", Family.KDF, "New|Extract|Expand"),
    "golang.org/x/crypto/blowfish": ("BLOWFISH", None, "NewCipher|NewSaltedCipher"),
    "golang.org/x/crypto/cast5": ("CAST5", None, "NewCipher"),
    "golang.org/x/crypto/sha3": ("SHA-3", Family.HASH, r"New\w+|Sum\d+|ShakeSum\d+"),
    "golang.org/x/crypto/curve25519": ("ECDH", _KEX, "X25519|ScalarMult|ScalarBaseMult"),
    "golang.org/x/crypto/ed25519": ("EDDSA", _SIG, "GenerateKey|NewKeyFromSeed|Sign|Verify"),
    "golang.org/x/crypto/blake2b": ("BLAKE2", Family.HASH, r"New\w*|Sum\d+"),
    "golang.org/x/crypto/blake2s": ("BLAKE2", Family.HASH, r"New\w*|Sum\d+"),
    "golang.org/x/crypto/md4": ("MD4", Family.HASH, "New"),
    "golang.org/x/crypto/ripemd160": ("RIPEMD-160", Family.HASH, "New"),
}

_IMPORT_BLOCK = re.compile(r"\bimport\s*+\((.*?)\)", re.DOTALL)
_IMPORT_SPEC = re.compile(r"(?:(?<![\w.])([A-Za-z_.]\w{0,127})\s+)?\"([^\"\n]+)\"")
_IMPORT_SINGLE = re.compile(r"^[ \t]*import\s+(?:([A-Za-z_.]\w*)\s+)?\"([^\"\n]+)\"", re.MULTILINE)
_MODE_CALL = re.compile(
    r"\bcipher\.New(GCM|CBC|CTR|CFB|OFB)(?:Encrypter|Decrypter|WithNonceSize|WithTagSize|\b)"
)
_CRYPTO_CONST = re.compile(r"\bcrypto\.(MD5|SHA1|SHA256|SHA384|SHA512|SHA3_256|SHA3_512)\b")
_ELLIPTIC = re.compile(r"\belliptic\.(P224|P256|P384|P521)\b")
_DSA_SIZE = re.compile(r"\bdsa\.L(\d+)N\d+\b")
_TLS = re.compile(
    r"\btls\.(?:Version(TLS1[0-3]|SSL30)|(X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024"
    r"|X25519|CurveP256|CurveP384|CurveP521)|(TLS_\w+))\b"
)
_JWT = re.compile(r"\bSigningMethod((?:RS|PS|ES|HS)\d{3}|EdDSA)\b")
_PQ_PATH = re.compile(r"(?:mlkem|kyber|mldsa|dilithium|slhdsa)\d*", re.I)
_MAKE = re.compile(r"make\(\s*+\[\]byte\s*+,\s*+([\w.\[\]\"]+)\s*+\)|\[(\d+)\]byte")
_DIGEST = re.compile(r"\b(md5|sha1|sha256|sha512|sha3)\.New(\d*)")


def _digest_name(package: str, size: str) -> str:
    if package == "sha3":
        return f"SHA3-{size or 256}"
    if package == "sha512" and size == "384":
        return "SHA-384"
    return {"md5": "MD5", "sha1": "SHA-1", "sha256": "SHA-256", "sha512": "SHA-512"}[package]


class GoDetector(Detector):
    """Detector for Go sources."""

    name = "go"
    quick_check = True
    learns_constants = True

    def applies_to(self, path: PurePath) -> bool:
        return path.suffix == ".go"

    def detect(self, path: PurePath, content: str) -> Iterable[CryptoAsset]:
        src = Source(content, shared=self.shared)
        out = Reporter(path, src.raw_lines, self.name, Confidence.HIGH)
        imports = self._imports(src)
        mode_match = _MODE_CALL.search(src.tokens)
        mode = mode_match.group(1) if mode_match else None

        # MACs and KDFs first: the hash they are given is their digest, not a use of its own.
        keyed_spans: list[tuple[int, int]] = []

        def order(item: tuple[str, tuple[str, int]]) -> tuple[bool, int]:
            known = _PACKAGES.get(item[0])
            return (not (known and known[1] in (Family.MAC, Family.KDF)), item[1][1])

        for import_path, (alias, offset) in sorted(imports.items(), key=order):
            known = _PACKAGES.get(import_path)
            if known:
                self._package(src, out, known, alias, offset, mode, keyed_spans)
                continue
            last = import_path.rsplit("/", 1)[-1]
            if _PQ_PATH.fullmatch(last):
                for parsed in parse(last):
                    note = f"imported package '{import_path}'"
                    out.add(src.line_of(offset), parsed, note=note)
        self._constants(src, out, "crypto" in imports)
        return out.assets

    @staticmethod
    def _imports(src: Source) -> dict[str, tuple[str, int]]:
        found: dict[str, tuple[str, int]] = {}

        def add(alias: str | None, path: str, offset: int) -> None:
            found.setdefault(path, (alias or path.rsplit("/", 1)[-1], offset))

        for block in _IMPORT_BLOCK.finditer(src.code):
            for m in _IMPORT_SPEC.finditer(src.code, block.start(1), block.end(1)):
                add(m.group(1), m.group(2), m.start(2))
        for m in _IMPORT_SINGLE.finditer(src.code):
            add(m.group(1), m.group(2), m.start(2))
        return found

    def _package(
        self,
        src: Source,
        out: Reporter,
        known: tuple[str, Family | None, str],
        alias: str,
        import_offset: int,
        mode: str | None,
        keyed_spans: list[tuple[int, int]],
    ) -> None:
        algorithm, family, functions = known
        matched = False
        for m in re.finditer(rf"\b{re.escape(alias)}\.({functions})\b", src.tokens):
            matched = True
            if family == Family.HASH and any(a <= m.start() < b for a, b in keyed_spans):
                continue
            called = re.compile(r"\s*+\(").match(src.tokens, m.end())
            args = src.arguments(called.end() - 1) if called else []
            if called and family in (Family.MAC, Family.KDF):
                keyed_spans.append((m.start(), m.end() + sum(len(a) + 2 for a in args)))
            out.add(src.line_of(m.start()), self._usage(src, algorithm, family, m, args, mode))
        if not matched:
            block = algorithm in ("AES", "DES")
            out.add(
                src.line_of(import_offset),
                Parsed(algorithm, family, mode=mode if block else None),
                note="reported at the import: no recognized call in this file",
            )

    def _usage(
        self,
        src: Source,
        algorithm: str,
        family: Family | None,
        m: re.Match[str],
        args: list[str],
        mode: str | None,
    ) -> Parsed:
        function = m.group(1)
        size: int | None = None
        curve = parameter_set = digest = None
        note = ""
        if algorithm == "RSA":
            if function.startswith("Generate"):
                size = src.integer(args[-1], m.start()) if args else None
                family, note = rsa_usage(src.tokens)
            elif function.startswith(("Sign", "Verify")):
                family = Family.SIGNATURE
            else:
                family = Family.ASYMMETRIC_CIPHER
        elif algorithm == "DSA":
            found = _DSA_SIZE.search(src.tokens)
            size = int(found.group(1)) if found else None
        elif algorithm == "ECDSA" and function == "GenerateKey":
            named = _ELLIPTIC.search(args[0]) if args else None
            curves = {c.group(1) for c in _ELLIPTIC.finditer(src.tokens)}
            if named or len(curves) == 1:
                curve = (named.group(1) if named else curves.pop()).replace("P", "P-")
        elif algorithm == "ECDH":
            curve = function.replace("P", "P-") if function.startswith("P") else "X25519"
        elif algorithm == "EDDSA":
            curve = "Ed25519"
        elif algorithm == "ML-KEM":
            parameter_set = f"ML-KEM-{re.sub(r'[^0-9]', '', function)}"
        elif algorithm == "AES":
            size = self._key_bits(src, args[0], m.start()) if args else None
            if size:
                algorithm = f"AES-{size}"
            else:
                note = "key size not determined (16/24/32-byte key chosen at runtime)"
        elif algorithm == "DES" and function == "NewTripleDESCipher":
            algorithm = "3DES"
        elif family in (Family.MAC, Family.KDF):
            digest = self._digest(src, args)
        elif algorithm == "SHA-256" and "224" in function:
            algorithm = "SHA-224"
        elif algorithm == "SHA-512" and "384" in function:
            algorithm = "SHA-384"
        elif algorithm == "SHA-3":
            bits = re.search(r"(\d{3})$", function)
            prefix = "SHAKE" if "hake" in function.lower() else "SHA3-"
            parameter_set = f"{prefix}{bits.group(1)}" if bits else None
        block = algorithm.startswith(("AES", "DES", "3DES", "BLOWFISH"))
        return Parsed(
            algorithm, family, size, curve, mode if block else None, parameter_set, digest, note
        )

    @staticmethod
    def _digest(src: Source, args: list[str]) -> str | None:
        """Digest constructor given to a MAC or KDF, directly or through a variable."""
        for argument in args:
            m = _DIGEST.search(argument)
            if m is None and re.fullmatch(r"[\w.\[\]\"]+", argument):
                words = re.findall(r"\w+", argument)
                if not words:
                    continue
                definition = re.compile(
                    rf"\b{re.escape(words[-1])}\"?\s*+(?::=|=|:)\s*(?:[^=\n]*?)?{_DIGEST.pattern}"
                )
                m = definition.search(src.code)
            if m:
                return _digest_name(m.group(1), m.group(2))
        candidates = set(_DIGEST.findall(src.tokens))
        return _digest_name(*candidates.pop()) if len(candidates) == 1 else None

    @staticmethod
    def _key_bits(src: Source, argument: str, offset: int) -> int | None:
        """AES key bits when the key buffer's length is visible in the file."""
        length: int | None = None
        m = _MAKE.search(argument)
        if m:
            length = src.integer(m.group(1) or m.group(2), offset)
        elif re.fullmatch(r"\w+(?:\[:\])?", argument):
            name = re.escape(argument.split("[")[0])
            definition = re.compile(
                rf"\b{name}\s*(?::=|=|\s)\s*+(?:make\(\s*+\[\]byte\s*+,\s*+([\w.\[\]\"]+)\s*+\)"
                rf"|\[(\d+)\]byte|\[\]byte\(\"([^\"\n]*)\"\))"
            )
            for found in definition.finditer(src.code, 0, offset):
                if found.group(3) is not None:
                    length = len(found.group(3))
                else:
                    length = src.integer(found.group(1) or found.group(2), offset)
        return length * 8 if length in (16, 24, 32) else None

    def _constants(self, src: Source, out: Reporter, has_crypto: bool) -> None:
        for m in _CRYPTO_CONST.finditer(src.tokens) if has_crypto else []:
            before = src.tokens[max(0, m.start() - 160) : m.start()]
            if re.search(r"(?:Sign|Verify)\w*\([^;\n]*$", before):
                continue  # names the digest of a signature already reported
            for parsed in parse(m.group(1)):
                out.add(src.line_of(m.start()), parsed)
        for m in _TLS.finditer(src.tokens):
            version, group, suite = m.groups()
            raw = version or group or suite
            if version:
                raw = "SSLv3" if version == "SSL30" else f"TLSv1.{version[-1]}"
            for parsed in parse(raw.removeprefix("Curve")):
                if parsed.algorithm == "ECDSA":
                    parsed = Parsed("ECDH", _KEX, curve=parsed.curve)
                out.add(src.line_of(m.start()), parsed)
        for m in _JWT.finditer(src.tokens):
            for parsed in parse(m.group(1)):
                out.add(src.line_of(m.start()), parsed)
