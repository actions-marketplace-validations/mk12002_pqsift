"""PHP detector: hash, openssl, sodium and password functions, and common frameworks.

PHP cryptography is mostly free functions with the algorithm in a string or a
constant: ``hash('sha256', $d)``, ``openssl_encrypt($d, 'aes-256-gcm', ...)``,
``password_hash($p, PASSWORD_BCRYPT)``. Names are resolved through constants in
the same file. MEDIUM confidence.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from pathlib import PurePath

from pqsift.core.models import CryptoAsset, Family
from pqsift.detectors.base import Detector, Reporter, rsa_usage
from pqsift.detectors.source import Source
from pqsift.rules.names import Parsed, canonical_curve, parse

_KDF, _SIG, _KEX, _HASH, _MAC = (
    Family.KDF, Family.SIGNATURE, Family.KEY_EXCHANGE, Family.HASH, Family.MAC,
)  # fmt: skip

#: a plain function call: not a method, not a static call, not a definition
_FREE = r"(?<![\w$>:])(?<!function )\\?"
#: function -> (position of the algorithm, what the function does with it)
_NAMED: dict[str, tuple[int, str | None, Family | None]] = {
    "hash": (0, None, None),
    "hash_file": (0, None, None),
    "hash_init": (0, None, None),
    "hash_hmac": (0, "HMAC", _MAC),
    "hash_hmac_file": (0, "HMAC", _MAC),
    "hash_pbkdf2": (0, "PBKDF2", _KDF),
    "hash_hkdf": (0, "HKDF", _KDF),
    "openssl_digest": (1, None, None),
    "openssl_pbkdf2": (4, "PBKDF2", _KDF),
    "openssl_encrypt": (1, None, None),
    "openssl_decrypt": (1, None, None),
    "openssl_cipher_iv_length": (0, None, None),
}
_NAMED_CALL = re.compile(_FREE + r"\b(" + "|".join(_NAMED) + r")\s*+\(")
_SHORT_HASH = re.compile(_FREE + r"\b(md5|sha1)(?:_file)?\s*+\(")
_CALLBACK = re.compile(r"\b(?:array_map|call_user_func(?:_array)?)\s*+\(\s*+['\"](md5|sha1)['\"]")
_SIGN = re.compile(_FREE + r"\bopenssl_(?:sign|verify)\s*+\(")
_RSA_CRYPT = re.compile(
    _FREE + r"\bopenssl_(?:public_encrypt|private_decrypt|public_decrypt|private_encrypt)\s*+\("
)
_PKEY_NEW = re.compile(_FREE + r"\bopenssl_(?:pkey_new|csr_new)\s*+\(")
_PKEY_TYPE = re.compile(r"\bOPENSSL_KEYTYPE_(RSA|DSA|DH|EC|ED25519|X25519|ED448|X448)\b")
_KEY_BITS = re.compile(r"['\"]private_key_bits['\"]\s*+=>\s*([^,\]\)\n]+)")
_CURVE_NAME = re.compile(r"['\"]curve_name['\"]\s*+=>\s*([^,\]\)\n]+)")
_PASSWORD = re.compile(r"\bPASSWORD_(BCRYPT|ARGON2ID|ARGON2I|DEFAULT)\b")
_MCRYPT = re.compile(
    r"\bMCRYPT_(RIJNDAEL_128|DES|3DES|TRIPLEDES|BLOWFISH|RC2|CAST_128|ARCFOUR|IDEA)\b"
)
_MCRYPT_ECB = re.compile(r"\bMCRYPT_MODE_ECB\b")
_TLS = re.compile(
    r"\b(?:STREAM_CRYPTO_METHOD|CURL_SSLVERSION|CURL_SSLVERSION_MAX)_(SSLv3|TLSv1_[0-3])\w*"
)
#: an array entry that configures cryptography, as in Laravel and Symfony files
_OPTION = re.compile(
    r"['\"](cipher|algo|algorithm|driver|digest|digest_alg|hash|hash_algo|alg)['\"]\s*+=>\s*+"
    r"['\"]([\w./-]{2,40})['\"]"
)
_JWT = re.compile(r"\bJWT\s*+::\s*+encode\s*+\(|\bnew\s+\\?(?:[\w\\]+\\)?Key\s*+\(")
_LARAVEL = re.compile(r"(?<![\w\\$>])(?:(Hash)::(?:make|check)|(bcrypt))\s*+\(")
_SECLIB = re.compile(
    r"(?<![\w$>])(?:(RSA|EC|DSA|DH)::create(?:Key|Parameters)|new\s+(AES|DES|TripleDES|RC4|RC2|Blowfish"
    r"|Rijndael|ChaCha20))\s*+\("
)

_SODIUM: list[tuple[re.Pattern[str], Parsed]] = [
    (re.compile(rf"\b{pattern}\w*"), parsed)
    for pattern, parsed in {
        r"sodium_crypto_sign": Parsed("EDDSA", _SIG, curve="Ed25519"),
        r"sodium_crypto_box": Parsed("ECDH", _KEX, curve="X25519"),
        r"sodium_crypto_kx": Parsed("ECDH", _KEX, curve="X25519"),
        r"sodium_crypto_scalarmult": Parsed("ECDH", _KEX, curve="X25519"),
        r"sodium_crypto_aead_x?chacha20poly1305": Parsed("CHACHA20", key_size=256),
        r"sodium_crypto_secret(?:box|stream)": Parsed(
            "CHACHA20", key_size=256, note="XSalsa20 or XChaCha20 with Poly1305"
        ),
        r"sodium_crypto_aead_aes256gcm": Parsed("AES-256", key_size=256, mode="GCM"),
        r"sodium_crypto_pwhash_scrypt": Parsed("SCRYPT", _KDF),
        r"sodium_crypto_pwhash(?!_scrypt)": Parsed("ARGON2", _KDF),
        r"sodium_crypto_generichash": Parsed("BLAKE2", _HASH),
        r"sodium_crypto_auth": Parsed("HMAC", _MAC, digest="SHA-512"),
    }.items()
]
_SECLIB_LOAD = re.compile(r"\b(RSA|DSA)\s*+::\s*+load(?:PrivateKey|PublicKey|Parameters)?\s*+\(")
_SECLIB_HASH = re.compile(r"->\s*+with(?:MGF)?Hash\s*+\((?!\s*+\))")


class PHPDetector(Detector):
    """Detector for PHP sources."""

    name = "php"
    quick_check = True
    learns_constants = True

    def applies_to(self, path: PurePath) -> bool:
        return path.suffix in (".php", ".phtml", ".php3", ".php4", ".php5", ".phps", ".inc")

    def detect(self, path: PurePath, content: str) -> Iterable[CryptoAsset]:
        if path.suffix == ".inc" and "<?" not in content[:2000]:
            return []  # other languages use .inc too
        src = Source(content, "php", shared=self.shared, characters=False)
        out = Reporter(path, src.raw_lines, self.name)
        self._functions(src, out)
        self._openssl(src, out)
        self._constants(src, out)
        self._frameworks(src, out)
        return out.assets

    @staticmethod
    def _names(src: Source, expression: str, offset: int) -> list[Parsed]:
        return [p for name in src.strings(expression, offset) for p in parse(name)]

    def _functions(self, src: Source, out: Reporter) -> None:
        for m in _NAMED_CALL.finditer(src.tokens):
            position, algorithm, family = _NAMED[m.group(1)]
            args = src.arguments(m.end() - 1)
            line = src.line_of(m.start(1))
            found = self._names(src, args[position], m.start()) if len(args) > position else []
            if algorithm is None:
                for parsed in found:
                    out.add(line, parsed)
            else:
                digest = next((p.algorithm for p in found if p.family == _HASH), None)
                out.add(line, algorithm, family=family, digest=digest)
        for m in _SHORT_HASH.finditer(src.tokens):
            for parsed in parse(m.group(1)):
                out.add(src.line_of(m.start(1)), parsed)
        for m in _CALLBACK.finditer(src.code):
            for parsed in parse(m.group(1)):
                out.add(src.line_of(m.start()), parsed)
        for pattern, parsed in _SODIUM:
            for m in pattern.finditer(src.tokens):
                if not src.tokens.endswith("function ", 0, m.start()):  # a polyfill defines it
                    out.add(src.line_of(m.start()), parsed)

    def _openssl(self, src: Source, out: Reporter) -> None:
        for m in _SIGN.finditer(src.tokens):
            args = src.arguments(m.end() - 1)
            named = re.search(r"OPENSSL_ALGO_(\w+)", args[3]) if len(args) > 3 else None
            found = parse(named.group(1)) if named else []
            note = "digest of a signature; the key decides the signature algorithm"
            if not found and len(args) > 3:
                found = self._names(src, args[3], m.start())
            elif len(args) <= 3:
                found, note = parse("sha1"), "SHA-1 is the default digest of this function"
            for parsed in found:
                out.add(src.line_of(m.start()), parsed, note=note)
        for m in _RSA_CRYPT.finditer(src.tokens):
            out.add(src.line_of(m.start()), "RSA", family=Family.ASYMMETRIC_CIPHER)
        for m in _PKEY_NEW.finditer(src.tokens):
            self._new_key(src, out, m)
        for m in _PKEY_TYPE.finditer(src.tokens):
            self._key_type(src, out, m)

    def _new_key(self, src: Source, out: Reporter, m: re.Match[str]) -> None:
        text = ", ".join(src.arguments(m.end() - 1))
        if _PKEY_TYPE.search(text):
            return  # reported where the type is written
        bits = _KEY_BITS.search(text)
        if bits:
            size = src.integer(bits.group(1), m.start())
            note = "RSA is the default key type"
            out.add(src.line_of(m.start()), "RSA", key_size=size, note=note)

    @staticmethod
    def _key_type(src: Source, out: Reporter, m: re.Match[str]) -> None:
        kind = m.group(1)
        start = max(src.code.rfind(";", 0, m.start()), m.start() - 600, 0)
        stop = src.code.find(";", m.end())
        around = src.code[start : min(stop if stop > 0 else len(src.code), m.end() + 600)]
        size, curve = None, None
        bits, name = _KEY_BITS.search(around), _CURVE_NAME.search(around)
        if bits and kind in ("RSA", "DSA", "DH"):
            size = src.integer(bits.group(1), m.start())
        if name and kind == "EC":
            for value in src.strings(name.group(1), m.start()):
                curve = canonical_curve(value)
        family, note = None, ""
        if kind == "RSA":
            family, note = rsa_usage(src.tokens)
        for parsed in parse({"EC": "ECDSA"}.get(kind, kind)):
            out.add(
                src.line_of(m.start()), parsed, family=family, key_size=size, curve=curve, note=note
            )  # fmt: skip

    @staticmethod
    def _constants(src: Source, out: Reporter) -> None:
        for m in _PASSWORD.finditer(src.tokens):
            name = {"DEFAULT": "BCRYPT"}.get(m.group(1), m.group(1).removesuffix("ID"))
            note = "PASSWORD_DEFAULT is bcrypt" if m.group(1) == "DEFAULT" else ""
            algorithm = "BCRYPT" if name == "BCRYPT" else "ARGON2"
            out.add(src.line_of(m.start()), algorithm, family=_KDF, note=note)
        ecb = _MCRYPT_ECB.search(src.tokens)
        for m in _MCRYPT.finditer(src.tokens):
            name = {"RIJNDAEL_128": "aes", "TRIPLEDES": "3des", "CAST_128": "cast5"}
            for parsed in parse(name.get(str(m.group(1)), str(m.group(1)))):
                out.add(src.line_of(m.start()), parsed, mode="ECB" if ecb else None)
        for m in _TLS.finditer(src.tokens):
            for parsed in parse(m.group(1).replace("_", ".")):
                out.add(src.line_of(m.start()), parsed)

    def _frameworks(self, src: Source, out: Reporter) -> None:
        for m in _OPTION.finditer(src.code):
            for parsed in parse(m.group(2)):
                out.add(src.line_of(m.start()), parsed, note=f"option '{m.group(1)}'")
        for m in _JWT.finditer(src.tokens):
            args = src.arguments(m.end() - 1)
            position = 2 if m.group().startswith("JWT") else 1
            for parsed in (
                self._names(src, args[position], m.start()) if len(args) > position else []
            ):
                if parsed.family in (_SIG, _MAC):
                    out.add(src.line_of(m.start()), parsed)
        for m in _LARAVEL.finditer(src.tokens):
            if m.group(2) or "Facades\\Hash" in src.code:
                note = "the default of Laravel's hasher" if m.group(1) else ""
                out.add(src.line_of(m.start()), "BCRYPT", family=_KDF, note=note)
        if "phpseclib" in src.code:
            for m in _SECLIB.finditer(src.tokens):
                self._phpseclib(src, out, m)
            for m in _SECLIB_LOAD.finditer(src.tokens):
                out.add(src.line_of(m.start()), m.group(1))
            for m in _SECLIB_HASH.finditer(src.tokens):
                for name in self._names(src, src.arguments(m.end() - 1)[0], m.start()):
                    out.add(src.line_of(m.start()), name)

    def _phpseclib(self, src: Source, out: Reporter, m: re.Match[str]) -> None:
        args = src.arguments(m.end() - 1)
        line = src.line_of(m.start())
        if m.group(1) == "EC":
            for parsed in self._names(src, args[0], m.start()) if args else []:
                out.add(line, parsed)
        elif m.group(1):
            size = src.integer(args[0], m.start()) if args else None
            for parsed in parse(m.group(1)):
                out.add(line, parsed, key_size=size)
        else:
            modes = src.strings(args[0], m.start()) if args else []
            for parsed in parse({"Rijndael": "AES"}.get(m.group(2), m.group(2))):
                out.add(line, parsed, mode=modes[0].upper() if len(modes) == 1 else None)
