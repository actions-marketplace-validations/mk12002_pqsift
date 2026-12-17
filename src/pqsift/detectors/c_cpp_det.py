"""C/C++ detector: OpenSSL, mbedTLS, libsodium, liboqs and Windows CNG.

C names algorithms three ways: in function identifiers (``EVP_aes_128_ecb``),
in string arguments to fetch functions (``EVP_MD_fetch(NULL, "SHA1", ...)``),
and in constants (``EVP_PKEY_RSA``). All three are read, and parameters set in
later calls on the same context are attached. MEDIUM confidence: dead code and
macro indirection across files cannot be seen.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from pathlib import PurePath

from pqsift.core.models import CryptoAsset, Family
from pqsift.detectors.base import Detector, Reporter, rsa_usage
from pqsift.detectors.source import Source
from pqsift.rules.names import Parsed, canonical_curve, parse

_SIG, _KEX, _HASH = Family.SIGNATURE, Family.KEY_EXCHANGE, Family.HASH

#: EVP_<algorithm> getters; the suffix is an algorithm name in its own right
_EVP_GETTER = re.compile(
    r"\bEVP_((?:aes|aria|camellia|sm4|des|rc4|rc2|bf|idea|cast5|seed|chacha20|md2|md4|md5|sha1"
    r"|sha224|sha256|sha384|sha512|sha3|shake|blake2|ripemd160|sm3)[a-z0-9_]*)\b"
)
#: functions whose string argument (at this position) names an algorithm
_NAMED = {
    "EVP_get_digestbyname": 0,
    "EVP_get_cipherbyname": 0,
    "EVP_MD_fetch": 1,
    "EVP_CIPHER_fetch": 1,
    "EVP_MAC_fetch": 1,
    "EVP_KDF_fetch": 1,
    "EVP_KEM_fetch": 1,
    "EVP_SIGNATURE_fetch": 1,
    "EVP_KEYEXCH_fetch": 1,
    "EVP_PKEY_CTX_new_from_name": 1,
    "EVP_PKEY_Q_keygen": 2,
    "EVP_EC_gen": 0,
    "OQS_KEM_new": 0,
    "OQS_SIG_new": 0,
}
_NAMED_CALL = re.compile(r"\b(" + "|".join(_NAMED) + r")\s*\(")
_OQS_NAME = re.compile(r"\bOQS_(?:KEM|SIG)_alg_(\w+)")
_PKEY_ID = re.compile(r"\bEVP_PKEY_CTX_new_id\s*\(")
PKEY_CONSTANTS = {
    "RSA": Parsed("RSA"),
    "RSA_PSS": Parsed("RSA", _SIG),
    "EC": Parsed("ECDSA"),
    "DSA": Parsed("DSA", _SIG),
    "DH": Parsed("DH", _KEX),
    "DHX": Parsed("DH", _KEX),
    "X25519": Parsed("ECDH", _KEX, curve="X25519"),
    "X448": Parsed("ECDH", _KEX, curve="X448"),
    "ED25519": Parsed("EDDSA", _SIG, curve="Ed25519"),
    "ED448": Parsed("EDDSA", _SIG, curve="Ed448"),
    "HKDF": Parsed("HKDF", Family.KDF),
}
_SIZE_SETTER = re.compile(
    r"\bEVP_PKEY_CTX_set_(?:rsa_keygen_bits|dsa_paramgen_bits|dh_paramgen_prime_len)\s*\("
)
_GROUP_SETTER = re.compile(r"\bEVP_PKEY_CTX_set_(?:group_name|ec_paramgen_curve_nid|dh_nid)\s*\(")
_NEXT_CONTEXT = re.compile(r"\bEVP_PKEY_CTX_new|^\}", re.MULTILINE)
_RSA_GENERATE = re.compile(r"\b(?:RSA_generate_key(_ex)?|EVP_RSA_gen)\s*\(")
_EC_NID = re.compile(r"\bEC_(?:KEY|GROUP)_new_by_curve_name\s*\(\s*NID_(\w+)")
_KEYED = re.compile(r"\b(HMAC|HMAC_Init_ex|PKCS5_PBKDF2_HMAC|PKCS5_PBKDF2_HMAC_SHA1)\s*\(")
_CNG = re.compile(
    r"\bBCRYPT_(\w+?)_ALGORITHM\b"
    r"|\bCALG_(MD5|SHA1|SHA_256|SHA_384|SHA_512|3DES|DES|RC4|AES_\d+)\b"
)
_TLS_LIST = re.compile(
    r"\bSSL_(?:CTX_)?(?:set_cipher_list|set_ciphersuites|set1_groups_list|set1_curves_list)\s*\("
)
_TLS_VERSION = re.compile(
    r"\b(SSL3|TLS1|TLS1_1|TLS1_2|TLS1_3)_VERSION\b"
    r"|\b(SSLv2|SSLv3|TLSv1|TLSv1_1)_(?:client_|server_)?method\b"
)

#: identifier pattern -> algorithm, for APIs that name the algorithm in the function
_TOKENS: dict[str, Parsed] = {
    r"MD5(?:_(?:Init|Update|Final))?(?=\s*\()": Parsed("MD5", _HASH),
    r"MD4(?:_(?:Init|Update|Final))?(?=\s*\()": Parsed("MD4", _HASH),
    r"SHA1(?:_(?:Init|Update|Final))?(?=\s*\()": Parsed("SHA-1", _HASH),
    r"SHA256(?:_(?:Init|Update|Final))?(?=\s*\()": Parsed("SHA-256", _HASH),
    r"SHA384(?:_(?:Init|Update|Final))?(?=\s*\()": Parsed("SHA-384", _HASH),
    r"SHA512(?:_(?:Init|Update|Final))?(?=\s*\()": Parsed("SHA-512", _HASH),
    r"RSA_(?:public|private)_(?:encrypt|decrypt)": Parsed("RSA"),
    r"RSA_(?:sign|verify)": Parsed("RSA", _SIG),
    r"DSA_(?:generate_(?:key|parameters\w*)|sign|verify)": Parsed("DSA", _SIG),
    r"DH_(?:generate_(?:key|parameters\w*)|compute_key)": Parsed("DH", _KEX),
    r"ECDSA_(?:sign|verify|do_sign|do_verify)\w*": Parsed("ECDSA", _SIG),
    r"ECDH_compute_key": Parsed("ECDH", _KEX),
    r"DES_(?:\w*(?:ecb|cbc|encrypt)\w*)": Parsed("DES"),
    r"RC4(?:_set_key)?(?=\s*\()": Parsed("RC4"),
    r"AES_set_(?:en|de)crypt_key": Parsed("AES"),
    r"X25519(?:_keygen)?(?=\s*\()": Parsed("ECDH", _KEX, curve="X25519"),
    r"ED25519_(?:sign|verify|keypair)": Parsed("EDDSA", _SIG, curve="Ed25519"),
    r"mbedtls_md5\w*": Parsed("MD5", _HASH),
    r"mbedtls_sha1\w*": Parsed("SHA-1", _HASH),
    r"mbedtls_sha256\w*": Parsed("SHA-256", _HASH),
    r"mbedtls_sha512\w*": Parsed("SHA-512", _HASH),
    r"mbedtls_aes_\w+": Parsed("AES"),
    r"mbedtls_gcm_\w+": Parsed("AES", mode="GCM"),
    r"mbedtls_des3\w*": Parsed("3DES"),
    r"mbedtls_des(?!3)\w*": Parsed("DES"),
    r"mbedtls_rsa_\w*(?:sign|verify)\w*": Parsed("RSA", _SIG),
    r"mbedtls_rsa_(?!\w*(?:sign|verify))\w+": Parsed("RSA"),
    r"mbedtls_ecdsa_\w+": Parsed("ECDSA", _SIG),
    r"mbedtls_ecdh_\w+": Parsed("ECDH", _KEX),
    r"mbedtls_chacha(?:20|chapoly)\w*": Parsed("CHACHA20"),
    r"crypto_box_\w+": Parsed(
        "ECDH", _KEX, note="libsodium crypto_box (X25519 key exchange + XSalsa20-Poly1305)"
    ),
    r"crypto_sign_\w+": Parsed("EDDSA", _SIG),
    r"crypto_aead_x?chacha20poly1305\w*": Parsed("CHACHA20"),
    r"crypto_secretbox_\w+": Parsed(
        "CHACHA20", note="libsodium secretbox (XSalsa20-Poly1305; mapped to the ChaCha20 family)"
    ),
    r"crypto_aead_aes256gcm\w*": Parsed("AES-256", key_size=256, mode="GCM"),
    r"crypto_hash_sha256\w*": Parsed("SHA-256", _HASH),
    r"crypto_hash_sha512\w*": Parsed("SHA-512", _HASH),
    r"crypto_generichash\w*": Parsed("BLAKE2", _HASH),
    r"crypto_pwhash\w*": Parsed("ARGON2", Family.KDF),
    r"crypto_kx_\w+": Parsed("ECDH", _KEX),
}
_TOKEN_RE = re.compile(
    r"(?<![\w.>])(?:" + "|".join(f"(?P<t{i}>{p})" for i, p in enumerate(_TOKENS)) + r")(?!\w)"
)
_TOKEN_VALUES = list(_TOKENS.values())


#: ``#define DIGEST(n) EVP_##n()``
_PASTING_MACRO = re.compile(
    r"^[ \t]*#[ \t]*define[ \t]+(\w+)\(([\w, ]*)\)((?:[^\n\\]|\\.|\\\n)*##(?:[^\n\\]|\\.|\\\n)*)",
    re.MULTILINE,
)
_SYMBOL_LOOKUP = re.compile(r"\b(?:dlsym|GetProcAddress)\s*\(")
_MAX_MACRO_USES = 200


def identifiers(text: str) -> list[Parsed]:
    """Algorithms named by library identifiers in ``text``."""
    found = [p for m in _EVP_GETTER.finditer(text) for p in parse(m.group(1))]
    for m in _TOKEN_RE.finditer(text):
        found.append(_TOKEN_VALUES[int(str(m.lastgroup)[1:])])
    return found


class CCppDetector(Detector):
    """Detector for C/C++ sources."""

    name = "c_cpp"
    learns_constants = True

    def applies_to(self, path: PurePath) -> bool:
        return path.suffix in (".c", ".h", ".cpp", ".cc", ".cxx", ".hpp", ".hh", ".hxx")

    def detect(self, path: PurePath, content: str) -> Iterable[CryptoAsset]:
        src = Source(content, shared=self.shared)
        out = Reporter(path, src.raw_lines, self.name)
        spans = self._keyed(src, out)

        for m in _EVP_GETTER.finditer(src.tokens):
            if any(a <= m.start() < b for a, b in spans):
                continue  # the digest of an HMAC/PBKDF2 call, already attached to it
            for parsed in parse(m.group(1)):
                out.add(src.line_of(m.start()), parsed)
        for m in _TOKEN_RE.finditer(src.tokens):
            out.add(src.line_of(m.start()), _TOKEN_VALUES[int(str(m.lastgroup)[1:])])

        self._assembled(src, out)
        self._fetches(src, out)
        self._key_generation(src, out)
        self._tls_and_platform(src, out)
        return out.assets

    def _assembled(self, src: Source, out: Reporter) -> None:
        """Function names put together by the preprocessor or looked up as text."""
        for macro in _PASTING_MACRO.finditer(src.code):
            names = [n.strip() for n in macro.group(2).split(",")]
            uses = re.compile(rf"(?<!define )\b{re.escape(macro.group(1))}\s*\(")
            for count, use in enumerate(uses.finditer(src.code)):
                if macro.start() <= use.start() < macro.end() or count > _MAX_MACRO_USES:
                    continue
                text = macro.group(3)
                for name, value in zip(names, src.arguments(use.end() - 1), strict=False):
                    text = re.sub(rf"\b{re.escape(name)}\b", lambda _, v=value: v, text)
                text = re.sub(r"\s*##\s*", "", text)
                for parsed in identifiers(text):
                    note = f"through the macro {macro.group(1)}"
                    out.add(src.line_of(use.start()), parsed, note=note)
        for m in _SYMBOL_LOOKUP.finditer(src.code):
            args = src.arguments(m.end() - 1)
            for name in src.strings(args[1], m.start()) if len(args) > 1 else []:
                for parsed in identifiers(name + "()"):
                    out.add(src.line_of(m.start()), parsed, note="function looked up by name")

    @staticmethod
    def _written(src: Source, name: str, offset: int) -> list[str]:
        """Text that ``strcpy``/``strcat``/``snprintf`` or a loop put into a buffer."""
        if not re.fullmatch(r"\w+", name):
            return []
        start = src.tokens.rfind("\n}", 0, offset) + 1
        pattern = re.compile(
            rf"\b(strcpy|strcat|strncat|strncpy|s?n?printf)\s*\(\s*{name}\s*,"
            rf"|\b{name}\s*\[\s*(\w+)\s*\]\s*=\s*(?:\(\w+\)\s*)?\(?\s*(\w+)\s*\[\s*\2\s*\]\s*"
            r"([\^+-])\s*(\w+|'.')"
        )
        text: str | None = None
        for m in pattern.finditer(src.code, start, offset):
            if m.group(3):  # out[i] = in[i] ^ KEY
                values = src.strings(m.group(3), m.start())
                key = src.resolve(m.group(5), m.start())
                if len(values) != 1 or len(key) != 1:
                    return []
                k = key[0] if isinstance(key[0], int) else ord(key[0][:1] or "\0")
                change = {"^": lambda c, k=k: c ^ k, "+": lambda c, k=k: c + k}.get(
                    m.group(4), lambda c, k=k: c - k
                )
                codes = [change(ord(c)) for c in values[0]]
                text = "".join(chr(c) for c in codes if 0 < c < 256)
                continue
            args = src.arguments(src.code.index("(", m.start()))
            function = m.group(1)
            if function.startswith("str"):
                values = src.strings(args[1], m.start()) if len(args) > 1 else []
            else:
                values = CCppDetector._printed(
                    src, args[2 if "n" in function[:2] else 1 :], m.start()
                )
            if len(values) != 1:
                return []
            text = (text or "") + values[0] if "cat" in function else values[0]
        return [text] if text else []

    @staticmethod
    def _printed(src: Source, args: list[str], offset: int) -> list[str]:
        """``"%s%d", "md", 5``: plain ``%s``, ``%d``, ``%u`` and ``%c`` only."""
        template = src.strings(args[0], offset) if args else []
        pieces = re.split(r"%[sducl]+", template[0]) if template else []
        if not pieces or any("%" in p for p in pieces) or len(pieces) != len(args):
            return []
        text = pieces[0]
        for argument, piece in zip(args[1:], pieces[1:], strict=True):
            values = src.resolve(argument, offset)
            if len(values) != 1:
                return []
            text += str(values[0]) + piece
        return [text]

    def _keyed(self, src: Source, out: Reporter) -> list[tuple[int, int]]:
        """Report HMAC and PBKDF2 calls; return their argument spans."""
        spans = []
        for m in _KEYED.finditer(src.tokens):
            args = src.arguments(m.end() - 1)
            spans.append((m.start(), m.end() + sum(len(a) + 2 for a in args)))
            digest = "SHA-1" if m.group(1).endswith("_SHA1") else None
            for argument in args:
                digest = digest or self._digest(src, argument, m.start())
            is_hmac = m.group(1) in ("HMAC", "HMAC_Init_ex")
            out.add(
                src.line_of(m.start()),
                "HMAC" if is_hmac else "PBKDF2",
                family=Family.MAC if is_hmac else Family.KDF,
                digest=digest,
            )
        return spans

    @staticmethod
    def _digest(src: Source, argument: str, offset: int) -> str | None:
        """Digest behind ``EVP_sha256()``, or behind a function pointer set to it."""
        m = _EVP_GETTER.search(argument)
        pointer = re.fullmatch(r"(\w+)\s*(?:\(\s*\)|\[\d\]\s*\(\s*\))?", argument)
        if m is None and pointer:
            definition = re.compile(
                rf"\b{re.escape(pointer.group(1))}\b[^;=\n]*?(?:=|\s)\s*\{{?\s*(EVP_\w+)"
            ).search(src.code, 0, offset)
            m = _EVP_GETTER.search(definition.group(1)) if definition else None
        for parsed in parse(m.group(1)) if m else []:
            if parsed.family == Family.HASH:
                return parsed.parameter_set or parsed.algorithm
        return None

    def _fetches(self, src: Source, out: Reporter) -> None:
        for m in _NAMED_CALL.finditer(src.code):
            function = m.group(1)
            args = src.arguments(m.end() - 1)
            position = _NAMED[function]
            if len(args) <= position:
                continue
            oqs = _OQS_NAME.search(args[position])
            names = [oqs.group(1)] if oqs else src.strings(args[position], m.start())
            names = self._written(src, args[position], m.start()) or names
            for name in names:
                for parsed in parse(name):
                    size, curve = None, None
                    if function == "EVP_PKEY_Q_keygen" and len(args) > 3:
                        for value in src.resolve(args[3], m.start()):
                            if isinstance(value, int):
                                size = value
                            else:
                                curve = canonical_curve(value)
                    elif function == "EVP_PKEY_CTX_new_from_name":
                        size, curve = self._context_parameters(src, m.end())
                    self._add_key(src, out, m.start(), parsed, size, curve)

    def _key_generation(self, src: Source, out: Reporter) -> None:
        for m in _PKEY_ID.finditer(src.tokens):
            args = src.arguments(m.end() - 1)
            parsed = PKEY_CONSTANTS.get(args[0].removeprefix("EVP_PKEY_")) if args else None
            if parsed is not None:
                size, curve = self._context_parameters(src, m.end())
                self._add_key(src, out, m.start(), parsed, size, curve)
        for m in _RSA_GENERATE.finditer(src.tokens):
            args = src.arguments(m.end() - 1)
            position = 1 if m.group(1) else 0
            size = src.integer(args[position], m.start()) if len(args) > position else None
            self._add_key(src, out, m.start(), Parsed("RSA"), size, None)
        for m in _EC_NID.finditer(src.tokens):
            curve = canonical_curve(m.group(1)) or m.group(1)
            out.add(src.line_of(m.start()), "ECDSA", curve=curve)

    @staticmethod
    def _add_key(
        src: Source, out: Reporter, offset: int, parsed: Parsed, size: int | None, curve: str | None
    ) -> None:
        family, note = parsed.family, ""
        if parsed.algorithm == "RSA" and family is None:
            family, note = rsa_usage(src.tokens)
        out.add(src.line_of(offset), parsed, family=family, key_size=size, curve=curve, note=note)

    @staticmethod
    def _context_parameters(src: Source, start: int) -> tuple[int | None, str | None]:
        """Parameters set on the key context before the next context or function end."""
        stop = _NEXT_CONTEXT.search(src.tokens, start)
        end = stop.start() if stop else min(len(src.tokens), start + 2000)
        size, curve = None, None
        setter = _SIZE_SETTER.search(src.tokens, start, end)
        if setter:
            args = src.arguments(setter.end() - 1)
            size = src.integer(args[1], setter.start()) if len(args) > 1 else None
        group = _GROUP_SETTER.search(src.tokens, start, end)
        if group:
            args = src.arguments(group.end() - 1)
            raw = args[1] if len(args) > 1 else ""
            names = [raw[4:]] if raw.startswith("NID_") else src.strings(raw, group.start())
            for name in names:
                curve = canonical_curve(name) or curve
                for parsed in parse(name):
                    size = parsed.key_size or size
        return size, curve

    def _tls_and_platform(self, src: Source, out: Reporter) -> None:
        for m in _CNG.finditer(src.tokens):
            for parsed in parse(m.group(1) or m.group(2)):
                out.add(src.line_of(m.start()), parsed)
        for m in _TLS_VERSION.finditer(src.tokens):
            raw = (m.group(1) or m.group(2)).replace("_", ".")
            raw = {"TLS1": "TLSv1.0", "SSL3": "SSLv3"}.get(raw, raw)
            for parsed in parse(raw):
                out.add(src.line_of(m.start()), parsed)
        for m in _TLS_LIST.finditer(src.code):
            args = src.arguments(m.end() - 1)
            for value in src.strings(args[1], m.start()) if len(args) > 1 else []:
                for token in re.split(r"[:,\s/*?]+", value):
                    for parsed in parse(token):
                        if parsed.algorithm == "ECDSA":
                            parsed = Parsed("ECDH", _KEX, curve=parsed.curve)
                        out.add(src.line_of(m.start()), parsed)
