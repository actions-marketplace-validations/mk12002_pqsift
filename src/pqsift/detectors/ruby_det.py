"""Ruby detector: ``digest`` and ``openssl`` from the standard library, and crypto gems.

Algorithms are constants (``Digest::SHA256``), strings (``OpenSSL::Cipher.new
'aes-256-gcm'``) or keyword arguments (``hash: 'sha256'``). Calls are read with
and without parentheses, and names are resolved through constants in the same
file. MEDIUM confidence: the call is real, the context is not proven.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from pathlib import PurePath

from pqsift.core.models import CryptoAsset, Family
from pqsift.detectors.base import Detector, Reporter, rsa_usage
from pqsift.detectors.source import Source
from pqsift.rules.names import Parsed, canonical_curve, parse

_KDF, _SIG, _KEX, _HASH = Family.KDF, Family.SIGNATURE, Family.KEY_EXCHANGE, Family.HASH

#: ``Digest::SHA256`` and ``OpenSSL::Digest::SHA256``, not ``MyApp::Digest::...``
_DIGEST = re.compile(
    r"(?<!\w)(?<!\w::)(?:OpenSSL::)?Digest::(MD4|MD5|SHA1|SHA224|SHA256|SHA384|SHA512|SHA2|RMD160"
    r"|RIPEMD160)\b"
)
_DIGEST_CALL = re.compile(
    r"\bOpenSSL::Digest(?:\.(?:new|digest|hexdigest|base64digest)\b|(?=\s*+\())"
)
_HMAC = re.compile(r"\bOpenSSL::HMAC(?:\.(?:new|digest|hexdigest|base64digest)\b)?")
_PKEY = re.compile(r"\bOpenSSL::PKey::(RSA|DSA|DH|EC)\b(?:::Group)?(?:\.(new|generate)\b)?")
_PKEY_NAMED = re.compile(
    r"\bOpenSSL::PKey\.(?:generate_key|generate_parameters|new_raw_private_key|new_raw_public_key)\b"
)
_CIPHER = re.compile(r"\bOpenSSL::Cipher(?:::Cipher)?\.new\b")
_CIPHER_CLASS = re.compile(
    r"\bOpenSSL::Cipher::(AES|DES|BF|RC4|RC2|CAST5|IDEA)(128|192|256)?\.new\b"
)
_KDF_CALL = re.compile(r"\bOpenSSL::(?:KDF|PKCS5)\.(pbkdf2_hmac_sha1|pbkdf2_hmac|hkdf|scrypt)\b")
_KEYWORD_HASH = re.compile(r"\bhash:\s*([^,)\n]+)")
_JWT = re.compile(r"\bJWT\.(?:encode|decode)\b")
_JWT_OPTION = re.compile(r"\balgorithms?:\s*+\[?\s*+[\"'](\w+)[\"']")
_TLS = re.compile(
    r"\bOpenSSL::SSL::(SSL3|TLS1|TLS1_1|TLS1_2|TLS1_3)_VERSION\b"
    r"|\bssl_version\s*+[:=]\s*+[:\"'](SSLv3|TLSv1|TLSv1_1|TLSv1_2)\b"
)
_SECURE_PASSWORD = re.compile(r"^[ \t]*has_secure_password\b([^\n]*)", re.MULTILINE)

_GEMS: list[tuple[re.Pattern[str], Parsed]] = [
    (re.compile(r"\bBCrypt::(?:Password|Engine)\b(?!::)"), Parsed("BCRYPT", _KDF)),
    (re.compile(r"\bArgon2::Password\b"), Parsed("ARGON2", _KDF)),
    (re.compile(r"\bSCrypt::(?:Password|Engine)\b"), Parsed("SCRYPT", _KDF)),
    (re.compile(r"\bRbNaCl::PasswordHash\.argon2\w*"), Parsed("ARGON2", _KDF)),
    (re.compile(r"\bRbNaCl::PasswordHash\.scrypt\b"), Parsed("SCRYPT", _KDF)),
    (re.compile(r"\bRbNaCl::(?:Signatures::Ed25519::)?SigningKey\b"), Parsed("EDDSA", _SIG)),
    (re.compile(r"\bRbNaCl::(?:PrivateKey|PublicKey|Box|SimpleBox)\b"), Parsed("ECDH", _KEX)),
    (re.compile(r"\bRbNaCl::(?:SecretBox|AEAD)\b"), Parsed("CHACHA20", key_size=256)),
    (re.compile(r"\bRbNaCl::Hash\.sha256\b"), Parsed("SHA-256", _HASH)),
    (re.compile(r"\bRbNaCl::Hash\.sha512\b"), Parsed("SHA-512", _HASH)),
    (re.compile(r"\bRbNaCl::Hash\.blake2b\b"), Parsed("BLAKE2", _HASH)),
    (re.compile(r"(?<!::)\bEd25519::(?:SigningKey|VerifyKey)\b"), Parsed("EDDSA", _SIG)),
    (re.compile(r"(?<!::)\bX25519::(?:Scalar|MontgomeryU)\b"), Parsed("ECDH", _KEX)),
]
_REQUIRES: list[tuple[re.Pattern[str], Parsed]] = [
    (re.compile(r"\brequire\s+['\"]bcrypt['\"]"), Parsed("BCRYPT", _KDF)),
    (re.compile(r"\brequire\s+['\"]argon2['\"]"), Parsed("ARGON2", _KDF)),
    (re.compile(r"\brequire\s+['\"]scrypt['\"]"), Parsed("SCRYPT", _KDF)),
]


def _arguments(src: Source, end: int) -> list[str]:
    """Arguments of a call that may have been written without parentheses."""
    rest = re.compile(r"[ \t]*(\()?").match(src.code, end)
    if rest and rest.group(1):
        return src.arguments(rest.end() - 1)
    stop = src.code.find("\n", end)
    line = src.code[end : stop if stop >= 0 else len(src.code)]
    if not line.startswith(" ") or re.match(r"\s*+(?:[=.&|)}\]?:]|$)", line):
        return []
    line = re.split(r"\s(?:if|unless|do)\s|[;}]", line)[0]
    return [part.strip() for part in line.split(",")]


class RubyDetector(Detector):
    """Detector for Ruby sources using the standard library and crypto gems."""

    name = "ruby"
    quick_check = True
    learns_constants = True

    def applies_to(self, path: PurePath) -> bool:
        return path.suffix in (".rb", ".rake", ".ru", ".gemspec") or path.name in (
            "Rakefile",
            "Gemfile",
        )

    def detect(self, path: PurePath, content: str) -> Iterable[CryptoAsset]:
        src = Source(content, "hash", shared=self.shared, characters=False)
        out = Reporter(path, src.raw_lines, self.name)
        attached = self._keyed(src, out)  # digests that belong to an HMAC or a KDF
        for m in _DIGEST.finditer(src.code):
            if not any(start <= m.start() < end for start, end in attached):
                for parsed in parse({"SHA2": "SHA256"}.get(m.group(1), m.group(1))):
                    out.add(src.line_of(m.start()), parsed)
        for m in _DIGEST_CALL.finditer(src.code):
            args = _arguments(src, m.end())
            if args and not any(start <= m.start() < end for start, end in attached):
                for parsed in self._named(src, args[0], m.start()):
                    out.add(src.line_of(m.start()), parsed)
        self._keys(src, out)
        self._ciphers(src, out)
        self._frameworks(src, out)
        return out.assets

    @staticmethod
    def _named(src: Source, expression: str, offset: int) -> list[Parsed]:
        if re.fullmatch(r":\w+", expression):  # a symbol
            return parse(expression[1:])
        return [p for name in src.strings(expression, offset) for p in parse(name)]

    def _digest_of(self, src: Source, expression: str, offset: int) -> str | None:
        """Digest named by ``'sha1'``, ``OpenSSL::Digest::SHA1.new`` or ``Digest.new('sha1')``."""
        m = _DIGEST.search(expression)
        if m:
            found = parse(m.group(1))
        else:
            inner = re.search(r"Digest(?:\.new)?\s*+\(\s*([^)]+)\)", expression)
            found = self._named(src, inner.group(1) if inner else expression, offset)
        return found[0].algorithm if found and found[0].family == _HASH else None

    def _keyed(self, src: Source, out: Reporter) -> list[tuple[int, int]]:
        spans = []
        for m in _HMAC.finditer(src.code):
            args = _arguments(src, m.end())
            digest = None
            for argument in args:
                digest = digest or self._digest_of(src, argument, m.start())
            out.add(src.line_of(m.start()), "HMAC", family=Family.MAC, digest=digest)
            spans.append((m.start(), m.end() + sum(len(a) + 3 for a in args)))
        for m in _KDF_CALL.finditer(src.code):
            args = _arguments(src, m.end())
            text = ", ".join(args)
            function = m.group(1)
            digest = "SHA-1" if function.endswith("sha1") else None
            keyword = _KEYWORD_HASH.search(text)
            if keyword:
                digest = self._digest_of(src, keyword.group(1), m.start())
            elif function == "pbkdf2_hmac" and args:
                digest = self._digest_of(src, args[-1], m.start())
            algorithm = {"hkdf": "HKDF", "scrypt": "SCRYPT"}.get(function, "PBKDF2")
            out.add(src.line_of(m.start()), algorithm, family=_KDF, digest=digest)
            spans.append((m.start(), m.end() + len(text) + 3 * (len(args) + 1)))
        return spans

    def _keys(self, src: Source, out: Reporter) -> None:
        for m in _PKEY.finditer(src.code):
            kind = m.group(1)
            size, curve = None, None
            args = _arguments(src, m.end()) if m.group(2) else []
            if args and kind == "EC":
                for name in src.strings(args[0], m.start()):
                    curve = canonical_curve(name)
            elif args:
                size = src.integer(args[0], m.start())
                size = size if size and 256 <= size <= 16384 else None
            algorithm = {"EC": "ECDSA"}.get(kind, kind)
            family, note = {"DH": _KEX, "DSA": _SIG}.get(kind), ""
            if kind == "RSA":
                family, note = rsa_usage(src.code)
            out.add(
                src.line_of(m.start()), algorithm, family=family, key_size=size, curve=curve, note=note
            )  # fmt: skip
        for m in _PKEY_NAMED.finditer(src.code):
            args = _arguments(src, m.end())
            bits = re.search(r"rsa_keygen_bits[\"']?\s*+(?:=>|:)\s*+(\d+)", ", ".join(args))
            for parsed in self._named(src, args[0], m.start()) if args else []:
                size = int(bits.group(1)) if bits else None
                out.add(src.line_of(m.start()), parsed, key_size=size)

    def _ciphers(self, src: Source, out: Reporter) -> None:
        for m in _CIPHER.finditer(src.code):
            args = _arguments(src, m.end())
            for parsed in self._named(src, args[0], m.start()) if args else []:
                out.add(src.line_of(m.start()), parsed)
        for m in _CIPHER_CLASS.finditer(src.code):
            args = ["", *_arguments(src, m.end())]
            text = " ".join(args)
            bits = m.group(2) or (re.search(r"\b(128|192|256)\b", text) or [None])[0]
            mode = re.search(r"[:\"'](ECB|CBC|CTR|GCM|CFB|OFB)\b", text, re.IGNORECASE)
            base = f"aes-{bits}" if m.group(1) == "AES" and bits else m.group(1)
            for parsed in parse(base):
                name = mode.group(1).upper() if mode else None
                out.add(src.line_of(m.start()), parsed, mode=name)

    def _frameworks(self, src: Source, out: Reporter) -> None:
        for patterns in (_GEMS, _REQUIRES):
            for pattern, parsed in patterns:
                for m in pattern.finditer(src.code):
                    out.add(src.line_of(m.start()), parsed)
        for m in _SECURE_PASSWORD.finditer(src.code):
            chosen = re.search(r"algorithm:\s*+:(\w+)", m.group(1))
            for parsed in parse(chosen.group(1) if chosen else "bcrypt"):
                note = "" if chosen else "the default of has_secure_password"
                out.add(src.line_of(m.start(1)), parsed, note=note)
        for m in _JWT.finditer(src.code):
            args = _arguments(src, m.end())
            for parsed in self._named(src, args[2], m.start()) if len(args) > 2 else []:
                out.add(src.line_of(m.start()), parsed)
        if "JWT" in src.code:
            for m in _JWT_OPTION.finditer(src.code):
                for parsed in parse(m.group(1)):
                    out.add(src.line_of(m.start()), parsed)
        for m in _TLS.finditer(src.code):
            raw = m.group(1) or m.group(2)
            raw = {"TLS1": "TLSv1.0", "SSL3": "SSLv3"}.get(raw, raw.replace("_", "."))
            for parsed in parse(raw):
                out.add(src.line_of(m.start()), parsed)
