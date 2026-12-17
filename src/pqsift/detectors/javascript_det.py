"""JavaScript/TypeScript detector: node:crypto, WebCrypto, JOSE and crypto libraries.

Calls are read with balanced arguments, so option objects may span lines, and
names are resolved through constants, object entries and wrapper functions in
the same file. MEDIUM confidence: JavaScript is too dynamic for certainty.
Names assembled from constants are folded (``source_fold``); names that only
exist at run time stay invisible (documented limitation).
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from pathlib import PurePath
from typing import NamedTuple

from pqsift.core.models import Confidence, CryptoAsset, Family
from pqsift.detectors.base import Detector, Reporter, rsa_usage
from pqsift.detectors.source import Source
from pqsift.rules.names import Parsed, canonical_curve, parse

_NODE_FUNCTIONS = (
    r"(createHash|createHmac|createCipheriv|createDecipheriv|createCipher|createDecipher"
    r"|createSign|createVerify|createECDH|getDiffieHellman|createDiffieHellmanGroup"
    r"|createDiffieHellman|generateKeyPairSync|generateKeyPair|generateKeySync|generateKey"
    r"|pbkdf2Sync|pbkdf2|scryptSync|scrypt|hkdfSync|hkdf)"
)
#: also ``crypto["createHash"](`` and the ``(0, crypto.createHash)(`` that bundlers emit
_NODE_CALL = re.compile(rf"(?<![\w$]){_NODE_FUNCTIONS}(?:[\"']\s*+\])?\s*+\)?\s*+\(")
#: ``{createHash: h}``, ``{createHash as h}`` and ``h = crypto.createHash``
_RENAMED = re.compile(
    rf"(?<![\w$.]){_NODE_FUNCTIONS}\s*+(?::|\bas\b)\s*+([A-Za-z_$][\w$]*)\s*+[,}}]"
    rf"|(?<![\w$.])([A-Za-z_$][\w$]*)\s*+=\s*+[\w$.()\"']*?\.\s*{_NODE_FUNCTIONS}(?:\.bind\([^()]*\))?"
    r"\s*(?=[;,\n)])"
)
_COMPUTED = re.compile(r"(?<![\w$])[\w$]+\s*+\[([^\[\]\n]{3,200})\]\s*+\(")
_NODE_NAME = re.compile(_NODE_FUNCTIONS)
_MAX_RENAMED = 40
_SUBTLE = re.compile(
    r"\bsubtle\s*+\.\s*+(encrypt|decrypt|sign|verify|generateKey|deriveKey|deriveBits|digest"
    r"|importKey|wrapKey|unwrapKey|encapsulateKey|encapsulateBits|decapsulateKey|decapsulateBits)"
    r"\s*+\("
)


def _property(name: str) -> re.Pattern[str]:
    return re.compile(rf"(?<![\w$]){name}[\"']?\s*+:\s*([^,}}\n]+)")


_NAME = _property("name")
_MODULUS = _property("modulusLength")
_CURVE = _property("namedCurve")
_LENGTH = _property("length")
_HASH = _property("hash")
_JOSE = re.compile(
    r"(?<![\w$])[\"']?(?:alg|algorithms?|keyManagementAlgorithms|contentEncryptionAlgorithms|enc)"
    r"[\"']?\s*+:\s*+(\[[^\]]*\]|[\"'][^\"'\n]+[\"'])"
)
_STRING = re.compile(r"[\"'`]([^\"'`\n]+)[\"'`]")
_IMPORT = re.compile(
    r"(?:\brequire\s*+\(\s*+[\"']([^\"']+)[\"']\s*+\)|\bfrom\s+[\"']([^\"']+)[\"']"
    r"|\bimport\s*+\(?\s*+[\"']([^\"']+)[\"'])"
)
_CRYPTOJS = re.compile(
    r"\bCryptoJS\s*+\.\s*+(MD5|SHA1|SHA224|SHA256|SHA384|SHA512|SHA3|RIPEMD160|AES|DES|TripleDES"
    r"|RC4|Rabbit|PBKDF2|HmacMD5|HmacSHA1|HmacSHA256|HmacSHA384|HmacSHA512)\b"
)
_FORGE = re.compile(
    r"\bforge\s*+\.\s*+(?:md\s*+\.\s*+(\w+)|pki\s*+\.\s*+(rsa)\s*+\.\s*+generateKeyPair)\b"
)
_NOBLE_PQ = re.compile(r"\b(ml_kem\d+|ml_dsa\d+|slh_dsa_\w+)\b")
_ELLIPTIC = re.compile(
    r"\bnew\s+(?:elliptic\s*+\.\s*+)?(?:EC|ec|EdDSA|eddsa)\s*+\(\s*+[\"'](\w+)[\"']"
)
_NODE_RSA = re.compile(r"\bnew\s+NodeRSA\s*+\(")
_TLS_OPTION = re.compile(
    r"(?<![\w$])[\"']?(minVersion|maxVersion|secureProtocol|ciphers|ecdhCurve|groups|sigalgs)"
    r"[\"']?\s*+:\s*+[\"'`]([^\"'`\n]+)[\"'`]"
)

#: package name -> canonical algorithm (None = inventory as a library)
_CRYPTO_PACKAGES: dict[str, str | None] = {
    "node-forge": None,
    "jsrsasign": None,
    "crypto-js": None,
    "elliptic": None,
    "tweetnacl": None,
    "libsodium-wrappers": None,
    "openpgp": None,
    "jose": None,
    "jsonwebtoken": None,
    "node-rsa": None,
    "@noble/curves": None,
    "@noble/hashes": None,
    "@noble/ciphers": None,
    "@noble/post-quantum": None,
    "mlkem": "ML-KEM",
    "crystals-kyber": "ML-KEM",
    "crystals-kyber-js": "ML-KEM",
    "bcrypt": "BCRYPT",
    "bcryptjs": "BCRYPT",
    "argon2": "ARGON2",
    "scrypt-js": "SCRYPT",
    "md5": "MD5",
    "sha1": "SHA-1",
}

#: WebCrypto names the shared parser cannot read on its own
_WEBCRYPTO = {
    "rsassa-pkcs1-v1_5": Parsed("RSA", Family.SIGNATURE),
    "aes-gcm": Parsed("AES", mode="GCM"),
    "aes-cbc": Parsed("AES", mode="CBC"),
    "aes-ctr": Parsed("AES", mode="CTR"),
    "aes-kw": Parsed("AES", mode="KW"),
}


class _Call(NamedTuple):
    function: str
    start: int
    args: list[str]


class JavaScriptDetector(Detector):
    """Detector for JavaScript and TypeScript sources."""

    name = "javascript"
    quick_check = True
    learns_constants = True

    def applies_to(self, path: PurePath) -> bool:
        if path.name.endswith((".d.ts", ".d.mts", ".d.cts")):
            return False  # declarations say what could be called; they call nothing
        return path.suffix in (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts")

    def detect(self, path: PurePath, content: str) -> Iterable[CryptoAsset]:
        src = Source(content, shared=self.shared, characters=False)
        out = Reporter(path, src.raw_lines, self.name)
        for call in self._node_calls(src):
            self._node_call(src, out, call)
        for m in _SUBTLE.finditer(src.code):
            self._subtle(src, out, m)
        self._tokens(src, out)
        self._imports(src, out)
        return out.assets

    # -- node:crypto --------------------------------------------------------

    @staticmethod
    def _node_calls(src: Source) -> Iterable[_Call]:
        """Calls of node:crypto functions, by name, by new name or by computed name."""
        for m in _NODE_CALL.finditer(src.code):
            yield _Call(m.group(1), m.start(), src.arguments(m.end() - 1))
        if "crypto" not in src.code:
            return
        renamed: dict[str, str] = {}
        for m in _RENAMED.finditer(src.code):
            new_name = m.group(2) or m.group(3)
            if not _NODE_NAME.fullmatch(new_name) and len(renamed) < _MAX_RENAMED:
                renamed[new_name] = m.group(1) or m.group(4)
        if renamed:
            names = "|".join(map(re.escape, sorted(renamed, key=len, reverse=True)))
            for m in re.finditer(rf"(?<![\w$.])({names})\s*+\(", src.tokens):
                yield _Call(renamed[m.group(1)], m.start(), src.arguments(m.end() - 1))
        for m in _COMPUTED.finditer(src.code):
            for name in src.strings(m.group(1), m.start()):
                if _NODE_NAME.fullmatch(name) and name not in m.group(1):
                    yield _Call(name, m.start(), src.arguments(m.end() - 1))

    def _node_call(self, src: Source, out: Reporter, m: _Call) -> None:
        function, start, args = m
        line = src.line_of(start)
        if function.startswith("scrypt"):
            out.add(line, "SCRYPT", family=Family.KDF)
            return
        if function.startswith("pbkdf2"):
            digest = None
            for name in src.strings(args[4], start) if len(args) > 4 else []:
                for parsed in parse(name):
                    digest = parsed.parameter_set or parsed.algorithm
            out.add(line, "PBKDF2", family=Family.KDF, digest=digest)
            return
        if not args:
            return
        if function == "createDiffieHellman":
            bits = src.integer(args[0], start)
            out.add(line, "DH", family=Family.KEY_EXCHANGE, key_size=bits)
            return
        names = src.strings(args[0], start)
        confidence = Confidence.LOW if len(names) > 1 else None
        for name in names:
            for parsed in parse(name):
                self._named(src, out, m, parsed, args, confidence)

    def _named(
        self,
        src: Source,
        out: Reporter,
        m: _Call,
        parsed: Parsed,
        args: list[str],
        confidence: Confidence | None,
    ) -> None:
        function, start, _ = m
        line = src.line_of(start)
        digest = parsed.parameter_set or parsed.algorithm
        if function == "createHmac":
            if parsed.family == Family.HASH:
                out.add(line, "HMAC", family=Family.MAC, digest=digest, confidence=confidence)
        elif function.startswith("hkdf"):
            if parsed.family == Family.HASH:
                out.add(line, "HKDF", family=Family.KDF, digest=digest, confidence=confidence)
        elif function in ("createSign", "createVerify"):
            note = ""
            if parsed.family == Family.HASH:
                note = "digest for a signature; key algorithm determined at runtime"
            out.add(line, parsed, note=note, confidence=confidence)
        elif function == "createECDH":
            out.add(
                line,
                "ECDH",
                family=Family.KEY_EXCHANGE,
                curve=parsed.curve,
                confidence=confidence,
            )
        elif function.startswith("generateKey"):
            options = " ".join(args[1:])
            size = self._option(src, _MODULUS, options, start)
            family, note = parsed.family, ""
            if parsed.algorithm == "RSA" and family is None:
                family, note = rsa_usage(src.code)
            if parsed.algorithm == "AES":
                size = self._option(src, _LENGTH, options, start)
                if size in (128, 192, 256):
                    parsed = Parsed(f"AES-{size}")
            out.add(
                line,
                parsed,
                family=family,
                key_size=size,
                curve=self._curve(src, options, start),
                note=note,
                confidence=confidence,
            )
        else:
            out.add(line, parsed, confidence=confidence)

    @staticmethod
    def _option(src: Source, pattern: re.Pattern[str], text: str, offset: int) -> int | None:
        m = pattern.search(text)
        return src.integer(m.group(1), offset) if m else None

    @staticmethod
    def _curve(src: Source, text: str, offset: int) -> str | None:
        m = _CURVE.search(text)
        curves = [canonical_curve(v) for v in src.strings(m.group(1), offset)] if m else []
        return curves[0] if len(curves) == 1 else None

    # -- WebCrypto ----------------------------------------------------------

    def _subtle(self, src: Source, out: Reporter, m: re.Match[str]) -> None:
        line = src.line_of(m.start())
        for argument in src.arguments(m.end() - 1):
            if re.fullmatch(r"[A-Za-z_$][\w$]*", argument):
                argument = self._object(src, argument) or argument
            names = [
                value
                for found in _NAME.finditer(argument)
                for value in src.strings(found.group(1), m.start())
            ]
            if not names and re.fullmatch(r"[\"'`][^\"'`]+[\"'`]|[\w$.]+", argument):
                names = src.strings(argument, m.start())
            digest = None
            hashed = _HASH.search(argument)
            for value in src.strings(hashed.group(1), m.start()) if hashed else []:
                for parsed in parse(value):
                    digest = parsed.algorithm
            for name in names:
                known = _WEBCRYPTO.get(name.lower())
                for parsed in [known] if known else parse(name):
                    if parsed.algorithm == "AES":
                        bits = self._option(src, _LENGTH, argument, m.start())
                        if bits in (128, 192, 256):
                            parsed = Parsed(f"AES-{bits}", key_size=bits, mode=parsed.mode)
                    keyed = parsed.family in (Family.MAC, Family.KDF)
                    out.add(
                        line,
                        parsed,
                        key_size=self._option(src, _MODULUS, argument, m.start()),
                        curve=self._curve(src, argument, m.start()),
                        digest=digest if keyed else None,
                    )

    @staticmethod
    def _object(src: Source, name: str) -> str | None:
        """Text of ``const name = { ... }`` if the file defines one."""
        m = re.search(rf"\b{re.escape(name)}\s*+(?::\s*+\w+\s*+)?=\s*+\{{", src.code)
        return "{" + ", ".join(src.arguments(m.end() - 1)) + "}" if m else None

    # -- library and configuration tokens -----------------------------------

    def _tokens(self, src: Source, out: Reporter) -> None:
        for m in _JOSE.finditer(src.code):
            for value in _STRING.findall(m.group(1)):
                for parsed in parse(value):
                    if parsed.family not in (Family.HASH, None) or parsed.mode:
                        out.add(src.line_of(m.start()), parsed)
        for m in _CRYPTOJS.finditer(src.tokens):
            for parsed in parse(m.group(1)):
                out.add(src.line_of(m.start()), parsed)
        for m in _FORGE.finditer(src.tokens):
            if m.group(2):
                self._forge_rsa(src, out, m)
            else:
                for parsed in parse(m.group(1)):
                    out.add(src.line_of(m.start()), parsed)
        for m in _NOBLE_PQ.finditer(src.tokens):
            line = src.line_of(m.start())
            if not re.search(r"\b(?:import|from|require)\b", src.raw_lines[line - 1]):
                for parsed in parse(m.group(1)):
                    out.add(line, parsed)
        for m in _ELLIPTIC.finditer(src.code):
            for parsed in parse(m.group(1)):
                out.add(src.line_of(m.start()), parsed)
        for m in _NODE_RSA.finditer(src.tokens):
            bits = re.search(r"\bb\s*+:\s*+(\d+)", " ".join(src.arguments(m.end() - 1)))
            out.add(src.line_of(m.start()), "RSA", key_size=int(bits.group(1)) if bits else None)
        for m in _TLS_OPTION.finditer(src.code):
            for value in re.split(r"[:,\s]+", m.group(2).replace("_method", "")):
                for parsed in parse(value) if not value.startswith(("!", "-")) else []:
                    if parsed.algorithm == "ECDSA" and m.group(1) in ("ecdhCurve", "groups"):
                        parsed = Parsed("ECDH", Family.KEY_EXCHANGE, curve=parsed.curve)
                    out.add(src.line_of(m.start()), parsed)

    def _forge_rsa(self, src: Source, out: Reporter, m: re.Match[str]) -> None:
        opening = src.code.find("(", m.end() - 1)
        args = src.arguments(opening) if opening >= 0 else []
        size = src.integer(args[0], m.start()) if args else None
        bits = re.search(r"\bbits\s*+:\s*+(\d+)", args[0]) if args else None
        family, note = rsa_usage(src.code)
        out.add(
            src.line_of(m.start()),
            "RSA",
            family=family,
            key_size=size or (int(bits.group(1)) if bits else None),
            note=note,
        )

    def _imports(self, src: Source, out: Reporter) -> None:
        for m in _IMPORT.finditer(src.code):
            target = m.group(1) or m.group(2) or m.group(3) or ""
            parts = target.split("/")
            package = "/".join(parts[:2]) if target.startswith("@") else parts[0]
            if package not in _CRYPTO_PACKAGES:
                continue
            line = src.line_of(m.start())
            if package.startswith("@noble/") and len(parts) > 2:
                for parsed in parse(re.sub(r"\.js$", "", parts[2])):
                    out.add(line, parsed, note=f"imported module '{target}'")
            algorithm = _CRYPTO_PACKAGES[package]
            if algorithm:
                for parsed in parse(algorithm):
                    out.add(line, parsed, note=f"imported package '{package}'")
            else:
                out.library(
                    line, package, "crypto library imported; usage not confirmed by call site"
                )
