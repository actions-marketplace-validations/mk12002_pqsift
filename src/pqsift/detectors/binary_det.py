"""Compiled code: ELF, PE and Mach-O programs, Go, .NET, Java archives and .pyc.

What ships is not always what the repository holds. Compiled files keep more
than one would think: the names of imported library functions, the text
handed to ``getInstance``, the published constants of ciphers. They are read
as data; nothing is loaded, executed or unpacked to disk.

A compiled file has no lines, so every finding is on line 1 and its note says
where it was seen. Findings are per file, not per call.
"""

from __future__ import annotations

import io
import re
import struct
import zipfile
import zlib
from collections.abc import Iterable, Iterator
from dataclasses import replace
from pathlib import PurePath

from pqsift.core.models import Confidence, CryptoAsset, Family
from pqsift.detectors import elf, jvm
from pqsift.detectors.base import Detector, Reporter
from pqsift.detectors.c_cpp_det import PKEY_CONSTANTS, identifiers
from pqsift.detectors.csharp_det import TYPES
from pqsift.detectors.java_det import JavaDetector
from pqsift.detectors.primitives_det import CHACHA_TEXT, TABLES, WORDS
from pqsift.detectors.python_det import HASHLIB_FUNCS
from pqsift.rules.names import Parsed, canonical_digest, parse

# -- native programs ----------------------------------------------------------

_NATIVE = (b"\x7fELF", b"MZ", b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"!<arch>\n", b"\x00asm")
_UNIVERSAL = b"\xca\xfe\xba\xbe"

#: NUL-bounded library function names. Mach-O puts an underscore in front.
_SYMBOL = re.compile(
    rb"(?<![A-Za-z0-9_])_?((?:EVP_|RSA_|DSA_|DH_|EC_|ECDSA_|ECDH_|MD[245]|SHA\d|AES_|DES_|RC4|HMAC"
    rb"|PKCS5_|X25519|ED25519|mbedtls_|crypto_|OQS_|SSL_|TLSv1|SSLv[23]|BCrypt|Crypt|gcry_|gnutls_|wc_"
    rb"|CC_MD|CC_SHA|CCHmac|CCCrypt|SecKey)[A-Za-z0-9_]{0,60})(?:@[\w.@]{1,30})?\x00"
)
_PLAIN_WORD = re.compile(r"MD[245]|SHA\d+|RC4|HMAC|X25519")
_MACH_O_WORD = re.compile(rb"\x00_(MD[245]|SHA\d+|RC4|HMAC|X25519)\x00")
#: functions that take an algorithm by name, which makes plain strings meaningful
_FETCHES = re.compile(
    rb"EVP_(?:MD|CIPHER|MAC|KDF|KEM|SIGNATURE|KEYEXCH)_fetch|EVP_get_(?:digest|cipher)byname"
    rb"|EVP_PKEY_CTX_new_from_name|EVP_PKEY_Q_keygen|EVP_EC_gen|OQS_(?:KEM|SIG)_new"
    rb"|SSL_(?:CTX_)?set_cipher_list|SSL_(?:CTX_)?set_ciphersuites|gcry_(?:md|cipher)_map_name"
)
_TEXT = re.compile(rb"(?<![\x20-\x7e])([\x20-\x7e]{2,200})\x00")
_WIDE_TEXT = re.compile(rb"(?:[\x20-\x7e]\x00){3,64}\x00\x00")

_OTHER_LIBRARIES: dict[str, Parsed] = {
    "CC_MD5": Parsed("MD5", Family.HASH),
    "CC_SHA1": Parsed("SHA-1", Family.HASH),
    "CC_SHA256": Parsed("SHA-256", Family.HASH),
    "CC_SHA512": Parsed("SHA-512", Family.HASH),
    "wc_InitMd5": Parsed("MD5", Family.HASH),
    "wc_InitSha": Parsed("SHA-1", Family.HASH),
    "wc_InitSha256": Parsed("SHA-256", Family.HASH),
    "wc_MakeRsaKey": Parsed("RSA"),
    "wc_ecc_make_key": Parsed("ECDSA"),
    "wc_Des3_SetKey": Parsed("3DES"),
    "TLSv1_method": Parsed("TLS-1.0", Family.PROTOCOL),
    "TLSv1_1_method": Parsed("TLS-1.1", Family.PROTOCOL),
    "SSLv3_method": Parsed("SSL-3.0", Family.PROTOCOL),
    "SSLv2_method": Parsed("SSL-2.0", Family.PROTOCOL),
    "EC_KEY_generate_key": Parsed("ECDSA"),
    "RSA_generate_key": Parsed("RSA"),
    "RSA_generate_key_ex": Parsed("RSA"),
    "HMAC": Parsed("HMAC", Family.MAC),
    "HMAC_Init_ex": Parsed("HMAC", Family.MAC),
    "PKCS5_PBKDF2_HMAC": Parsed("PBKDF2", Family.KDF),
    "PKCS5_PBKDF2_HMAC_SHA1": Parsed("PBKDF2", Family.KDF, digest="SHA-1"),
}
#: OpenSSL object numbers (obj_mac.h); these are part of its stable interface
_PKEY_IDS = {
    6: "RSA", 912: "RSA_PSS", 28: "DH", 920: "DHX", 116: "DSA", 408: "EC", 1034: "X25519",
    1035: "X448", 1087: "ED25519", 1088: "ED448", 1036: "HKDF",
}  # fmt: skip
_CURVE_IDS = {
    415: "P-256", 715: "P-384", 716: "P-521", 714: "secp256k1", 409: "P-192", 713: "P-224",
}  # fmt: skip
_RSA_SIZES = frozenset({512, 768, 1024, 1536, 2048, 3072, 4096, 8192, 16384})
#: function -> position of the key size argument
_SIZED = {
    "RSA_generate_key": 0,
    "RSA_generate_key_ex": 1,
    "EVP_PKEY_CTX_set_rsa_keygen_bits": 1,
    "EVP_PKEY_Q_keygen": 3,
}

# -- Go -----------------------------------------------------------------------

_GO_BUILD = (b"\xff Go buildinf:", b"Go build ID: ")
_GO_FUNCTION = re.compile(
    rb"(?<![\w/.])((?:crypto/(?:md5|sha1|sha256|sha512|sha3|des|rc4|aes|rsa|dsa|ecdsa|ecdh|ed25519|mlkem"
    rb"|hmac|tls)|golang\.org/x/crypto/[\w/]{2,30}))\.([A-Z]\w{1,40})\x00"
)
_GO_PACKAGES: dict[str, Parsed] = {
    "md5": Parsed("MD5", Family.HASH),
    "sha1": Parsed("SHA-1", Family.HASH),
    "sha256": Parsed("SHA-256", Family.HASH),
    "sha512": Parsed("SHA-512", Family.HASH),
    "sha3": Parsed("SHA-3", Family.HASH),
    "md4": Parsed("MD4", Family.HASH),
    "ripemd160": Parsed("RIPEMD-160", Family.HASH),
    "des": Parsed("DES"),
    "rc4": Parsed("RC4"),
    "aes": Parsed("AES"),
    "rsa": Parsed("RSA"),
    "dsa": Parsed("DSA", Family.SIGNATURE),
    "ecdsa": Parsed("ECDSA", Family.SIGNATURE),
    "ecdh": Parsed("ECDH", Family.KEY_EXCHANGE),
    "ed25519": Parsed("EDDSA", Family.SIGNATURE, curve="Ed25519"),
    "curve25519": Parsed("ECDH", Family.KEY_EXCHANGE, curve="X25519"),
    "mlkem": Parsed("ML-KEM", Family.KEY_EXCHANGE),
    "blowfish": Parsed("BLOWFISH"),
    "chacha20poly1305": Parsed("CHACHA20", key_size=256),
    "bcrypt": Parsed("BCRYPT"),
    "scrypt": Parsed("SCRYPT"),
    "argon2": Parsed("ARGON2"),
    "pbkdf2": Parsed("PBKDF2", Family.KDF),
    "hmac": Parsed("HMAC", Family.MAC),
}

# -- .NET ---------------------------------------------------------------------

_NET_NAME = re.compile(
    rb"(?<=\x00)((?:get_)?(?:" + "|".join(sorted(TYPES, key=len, reverse=True)).encode()
    + rb"))(?:CryptoServiceProvider|Managed|Cng|OpenSsl)?(?=\x00)"
)  # fmt: skip

# -- archives -----------------------------------------------------------------

_CRYPTO_CLASS = re.compile(
    rb"java/security/|javax/crypto/|javax/net/ssl/|org/bouncycastle/|io/jsonwebtoken/|com/auth0/jwt"
    rb"|org/apache/commons/codec/digest|com/google/common/hash"
)
_MAX_ENTRIES = 50_000
_MAX_ENTRY = 16_000_000
_MAX_UNPACKED = 400_000_000

# -- Python bytecode ------------------------------------------------------------

_PYC_TEXT = re.compile(rb"[zZ\xfa\xda]([\x02-\x40])")
_PYC_LONG_TEXT = re.compile(rb"[aAu\xe1\xc1\xf5]([\x02-\xff]\x00\x00\x00)")
_PYC_SIZES = (1024, 2048, 3072, 4096)


class BinaryDetector(Detector):
    """Reads compiled programs, libraries and archives."""

    name = "binary"

    def applies_to(self, path: PurePath) -> bool:
        return True

    def detect(self, path: PurePath, content: str) -> Iterable[CryptoAsset]:
        return []

    def detect_binary(self, path: PurePath, raw: bytes) -> Iterable[CryptoAsset]:
        out = Reporter(path, [], self.name)
        if raw[:4] == b"PK\x03\x04":
            return self._archive(path, raw)
        if raw[:4] == jvm.MAGIC and path.suffix == ".class":
            return _summarize(path, [(str(path.name), self._class(path, raw))])
        if path.suffix in (".pyc", ".pyo"):
            self._python(raw, out)
        elif raw.startswith((*_NATIVE, _UNIVERSAL)):
            if any(mark in raw for mark in _GO_BUILD):
                self._go(raw, out)
            elif raw[:2] == b"MZ" and b"BSJB" in raw:
                self._dotnet(raw, out)
            else:
                self._native(raw, out)
                self._constants(raw, out)
        return out.assets

    # -- native ---------------------------------------------------------------

    def _native(self, raw: bytes, out: Reporter) -> None:
        names = {m.group(1).decode("ascii") for m in _SYMBOL.finditer(raw)}
        symbols = elf.names(raw)
        # ``SHA1`` is a function of OpenSSL, but also a word that programs print
        names = {n for n in names if not _PLAIN_WORD.fullmatch(n) or n in symbols}
        names |= {m.group(1).decode("ascii") for m in _MACH_O_WORD.finditer(raw)}
        arguments = self._arguments(raw, out) if raw[:4] == b"\x7fELF" else set()
        for name in sorted(names):
            known = _OTHER_LIBRARIES.get(name)
            for parsed in [known] if known else identifiers(name + "()"):
                if parsed.algorithm not in arguments:
                    out.add(1, parsed, note=f"imports or defines {name}")
        if _FETCHES.search(raw):
            for m in _TEXT.finditer(raw):
                self._fetched(m.group(1).decode("ascii"), out)
        if b"BCryptOpenAlgorithmProvider\x00" in raw:
            for m in _WIDE_TEXT.finditer(raw):
                self._fetched(m.group().decode("utf-16-le", "ignore").rstrip("\0"), out)

    @staticmethod
    def _fetched(text: str, out: Reporter) -> None:
        """A string in a program that looks algorithms up by name."""
        if text.lower() in ("ec", "des", "rsa", "dh", "dsa") and not text.isupper():
            return  # too short to mean anything in lower case
        tokens = text.split(":") if ":" in text and " " not in text else [text]
        for token in tokens[:64]:
            for parsed in parse(token) if re.fullmatch(r"[\w.@+/-]{3,64}", token) else []:
                note = f"holds the name '{token}' and looks algorithms up by name"
                out.add(1, parsed, note=note)

    @staticmethod
    def _arguments(raw: bytes, out: Reporter) -> set[str]:
        """Key sizes, key types and curves handed to OpenSSL as constants."""
        reported = set()
        for name, values in elf.calls(raw):
            parsed, note = None, f"argument of {name}"
            if name in _SIZED and values.get(_SIZED[name]) in _RSA_SIZES:
                parsed = Parsed("RSA", key_size=values[_SIZED[name]])
            elif name == "EVP_PKEY_CTX_new_id" and values.get(0) in _PKEY_IDS:
                parsed = PKEY_CONSTANTS[_PKEY_IDS[values[0]]]
            elif name in ("EC_KEY_new_by_curve_name", "EC_GROUP_new_by_curve_name"):
                curve = _CURVE_IDS.get(values.get(0, 0))
                parsed = Parsed("ECDSA", curve=curve) if curve else None
            if parsed is not None:
                reported.add(parsed.algorithm)
                out.add(1, parsed, note=note)
        return reported

    @staticmethod
    def _constants(raw: bytes, out: Reporter) -> None:
        """Ciphers built into the program itself, by their published constants."""
        for parsed, table in TABLES:
            if bytes.fromhex(table) in raw:
                note = "contains the substitution table of this cipher"
                out.add(1, parsed, note=note)
        for parsed, words in WORDS.values():
            forms = (
                [bytes.fromhex(w) for w in words],
                [bytes.fromhex(w)[::-1] for w in words],
            )
            if any(all(word in raw for word in form) for form in forms):
                out.add(1, parsed, note="contains the round constants of this algorithm")
        if CHACHA_TEXT.encode() in raw:
            note = "contains the constant text of this cipher"
            out.add(1, WORDS["CHACHA20"][0], note=note)

    # -- Go ---------------------------------------------------------------------

    @staticmethod
    def _go(raw: bytes, out: Reporter) -> None:
        """Function names survive in Go programs, also in stripped ones.

        Only functions the linker kept are there, so a name is real use. But
        ``crypto/tls`` pulls in a dozen algorithms by itself: with it in the
        program, the ones it brings are reported with LOW confidence.
        """
        functions: dict[str, set[str]] = {}
        for m in _GO_FUNCTION.finditer(raw):
            functions.setdefault(m.group(1).decode(), set()).add(m.group(2).decode())
        with_tls = "crypto/tls" in functions
        for package in sorted(functions):
            parsed = _GO_PACKAGES.get(package.rsplit("/", 1)[-1])
            if parsed is None:
                continue
            names = functions[package]
            if package == "crypto/des" and "NewTripleDESCipher" in names:
                parsed = Parsed("3DES")
            brought = with_tls and package.startswith("crypto/") and package != "crypto/dsa"
            note = f"links {package}.{min(names)}"
            if brought:
                note += "; crypto/tls uses it too"
            confidence = Confidence.LOW if brought else None
            out.add(1, parsed, note=note, confidence=confidence)

    # -- .NET ---------------------------------------------------------------------

    @staticmethod
    def _dotnet(raw: bytes, out: Reporter) -> None:
        metadata = raw[raw.index(b"BSJB") :]
        if b"\x00System.Security.Cryptography\x00" not in metadata:
            return
        for m in _NET_NAME.finditer(metadata):
            name = m.group(1).decode("ascii")
            parsed = TYPES[name.removeprefix("get_")]
            out.add(1, parsed, note=f"uses {name} of System.Security.Cryptography")
        for m in _WIDE_TEXT.finditer(metadata):
            text = m.group().decode("utf-16-le", "ignore").rstrip("\0")
            if b"CreateFromName\x00" in metadata:
                for parsed in parse(text.strip()):
                    out.add(1, parsed, note=f"holds the name '{text.strip()}'")

    # -- Java -----------------------------------------------------------------------

    def _archive(self, path: PurePath, raw: bytes) -> list[CryptoAsset]:
        budget = [_MAX_UNPACKED, _MAX_ENTRIES]
        return _summarize(path, self._classes(path, raw, budget, nested=False))

    def _classes(
        self, path: PurePath, raw: bytes, budget: list[int], nested: bool
    ) -> Iterator[tuple[str, list[CryptoAsset]]]:
        """(class, findings) for each class of a jar, war or fat jar."""
        try:
            with zipfile.ZipFile(io.BytesIO(raw)) as archive:
                for info in sorted(archive.infolist(), key=lambda i: i.filename):
                    inner = info.filename.endswith((".jar", ".war")) and not nested
                    if not inner and not info.filename.endswith(".class"):
                        continue
                    budget[1] -= 1
                    limit = min(_MAX_ENTRY * (4 if inner else 1), budget[0])
                    if budget[1] < 0 or budget[0] <= 0 or info.file_size > limit:
                        continue
                    with archive.open(info) as file:
                        data = file.read(limit + 1)  # the size in the header may be a lie
                    budget[0] -= len(data)
                    if len(data) > limit:
                        continue
                    if inner:
                        yield from self._classes(path, data, budget, nested=True)
                    elif _CRYPTO_CLASS.search(data):
                        yield info.filename, self._class(path, data)
        except (zipfile.BadZipFile, zlib.error, OSError, EOFError, RuntimeError,
                NotImplementedError, ValueError, struct.error):  # fmt: skip
            return

    @staticmethod
    def _class(path: PurePath, data: bytes) -> list[CryptoAsset]:
        try:
            lines = jvm.statements(data)
        except ValueError:
            return []
        return list(JavaDetector().detect(path, "\n".join(lines)))

    # -- Python -----------------------------------------------------------------------

    @staticmethod
    def _python(raw: bytes, out: Reporter) -> None:
        """Names and constants of a ``.pyc``, taken from its text without unmarshalling it."""
        names = set(_marshalled_text(raw))
        sizes = [s for s in _PYC_SIZES if b"i" + struct.pack("<I", s) in raw
                 or b"\xe9" + struct.pack("<I", s) in raw]  # fmt: skip
        size = sizes[0] if len(sizes) == 1 else None
        if "hashlib" in names:
            for name in sorted(names & HASHLIB_FUNCS.keys()):
                for parsed in parse(name):
                    out.add(1, parsed, note=f"uses hashlib and the name '{name}'")
        if names & {"cryptography", "Crypto", "Cryptodome"} or any(
            n.startswith(("cryptography.", "Crypto.", "Cryptodome.")) for n in names
        ):
            _python_library(names, size, out)
        if "hmac" in names:
            digests = {canonical_digest(n) for n in names} - {None}
            digest = digests.pop() if len(digests) == 1 else None
            out.add(1, "HMAC", family=Family.MAC, digest=digest, note="uses the hmac module")


def _python_library(names: set[str], size: int | None, out: Reporter) -> None:
    """Names that belong to pyca/cryptography and PyCryptodome."""
    modes = [n for n in ("ECB", "CBC", "CTR", "GCM", "CFB", "OFB") if n in names]
    mode = modes[0] if len(modes) == 1 else None
    ciphers = {
        "AES": "AES", "AESGCM": "AES", "AESCCM": "AES", "TripleDES": "3DES", "DES3": "3DES",
        "DES": "DES", "ARC4": "RC4", "Blowfish": "BLOWFISH", "ChaCha20Poly1305": "CHACHA20",
        "ChaCha20": "CHACHA20", "PBKDF2HMAC": "PBKDF2", "PBKDF2": "PBKDF2", "Scrypt": "SCRYPT",
        "HKDF": "HKDF",
    }  # fmt: skip
    for name in sorted(names & ciphers.keys()):
        own = {"AESGCM": "GCM", "AESCCM": "CCM"}.get(name)
        chosen = own or (mode if ciphers[name] in ("AES", "3DES", "DES", "BLOWFISH") else None)
        out.add(1, ciphers[name], mode=chosen, note=f"uses the name '{name}'")
    for name in sorted(names & {"MD5", "SHA1", "SHA256", "SHA384", "SHA512", "MD4", "MD2"}):
        for parsed in parse(name):
            out.add(1, parsed, note=f"uses the name '{name}'")
    if names & {"generate_private_key", "generate"}:
        if names & {"rsa", "RSA"}:
            out.add(1, "RSA", key_size=size, note="generates RSA keys")
        if names & {"dsa", "DSA"}:
            out.add(1, "DSA", key_size=size, note="generates DSA keys")
        curves = [n for n in names if n.startswith(("SECP", "BrainpoolP"))]
        if curves:
            for parsed in parse(sorted(curves)[0]):
                out.add(1, parsed, note="generates elliptic-curve keys")
        for name in sorted(names):
            if name in ("X25519PrivateKey", "X448PrivateKey"):
                curve = name.removesuffix("PrivateKey")
                out.add(1, "ECDH", family=Family.KEY_EXCHANGE, curve=curve, note=f"uses {name}")
            elif name in ("Ed25519PrivateKey", "Ed448PrivateKey"):
                out.add(1, "EDDSA", curve=name.removesuffix("PrivateKey"), note=f"uses {name}")


def _marshalled_text(raw: bytes) -> Iterator[str]:
    """Strings of a marshal stream: a type byte, a length, then the text."""
    for pattern in (_PYC_TEXT, _PYC_LONG_TEXT):
        for m in pattern.finditer(raw):
            length = int.from_bytes(m.group(1), "little")
            text = raw[m.end() : m.end() + length]
            if len(text) == length and text.isascii() and text.decode("ascii").isprintable():
                yield text.decode("ascii")


def _summarize(
    path: PurePath, classes: Iterable[tuple[str, list[CryptoAsset]]]
) -> list[CryptoAsset]:
    """One finding per distinct use in an archive, with the classes that hold it."""
    first: dict[tuple[object, ...], CryptoAsset] = {}
    holders: dict[tuple[object, ...], list[str]] = {}
    for name, assets in classes:
        for asset in assets:
            key: tuple[object, ...] = (asset.algorithm, asset.key_size, asset.curve, asset.mode, asset.usage_family,
                   asset.digest, asset.parameter_set)  # fmt: skip
            first.setdefault(key, asset)
            if name not in holders.setdefault(key, []):
                holders[key].append(name)
    found = []
    for used, asset in first.items():
        where = holders[used][0] + (
            f" and {len(holders[used]) - 1} more" if holders[used][1:] else ""
        )
        note = f"compiled class {where}" + (f"; {asset.note}" if asset.note else "")
        found.append(replace(asset, line_number=1, detector=BinaryDetector.name, note=note,
                             file_path=str(path)))  # fmt: skip
    return found
