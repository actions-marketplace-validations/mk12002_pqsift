"""Home-made cryptography: algorithms written out instead of called from a library.

Such code names no algorithm and calls no API, but most algorithms cannot be
written without their published constants: the AES S-box, the SHA-256 round
constants, the primes of RFC 3526. A few have no constants and a shape that is
just as telling (the RC4 key schedule). Both are looked for here, in source of
any language; the same tables serve the compiled files in ``binary_det``.

One coincidence proves nothing, so every rule needs several constants together,
and constants that other code uses too (0x9e3779b9 in hash tables, 0x67452301
in MD4, MD5 and SHA-1) never count on their own.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from pathlib import PurePath

from pqsift.core.models import Confidence, CryptoAsset, Family
from pqsift.detectors.base import Detector, Reporter, tame
from pqsift.detectors.source import Source
from pqsift.rules.names import Parsed

_HASH, _KEX, _SIG = Family.HASH, Family.KEY_EXCHANGE, Family.SIGNATURE

#: algorithm -> round constants as big-endian hex; two of them have to occur
WORDS: dict[str, tuple[Parsed, tuple[str, ...]]] = {
    "MD5": (Parsed("MD5", _HASH), ("d76aa478", "e8c7b756", "242070db", "c1bdceee")),
    "SHA-1": (Parsed("SHA-1", _HASH), ("ca62c1d6", "8f1bbcdc", "6ed9eba1", "5a827999")),
    "RIPEMD-160": (Parsed("RIPEMD-160", _HASH), ("a953fd4e", "50a28be6", "5c4dd124", "7a6d76e9")),
    "SHA-256": (Parsed("SHA-256", _HASH), ("71374491", "b5c0fbcf", "e9b5dba5", "3956c25b")),
    "SHA-512": (
        Parsed("SHA-512", _HASH),
        ("428a2f98d728ae22", "7137449123ef65cd", "b5c0fbcfec4d3b2f", "e9b5dba58189dbbc"),
    ),
    "SHA-3": (
        Parsed("SHA-3", _HASH),
        ("800000000000808a", "8000000080008000", "8000000080008081", "8000000000008089"),
    ),
    "SM3": (Parsed("SM3", _HASH), ("7380166f", "4914b2b9", "172442d7", "da8a0600")),
    "SM4": (Parsed("SM4"), ("a3b1bac6", "56aa3350", "677d9197", "b27022dc")),
    "BLOWFISH": (Parsed("BLOWFISH"), ("d1310ba6", "98dfb5ac", "2ffd72db", "d01adfb7")),
    "CAST5": (Parsed("CAST5"), ("30fb40d4", "9fa0ff0b", "6beccd2f", "3f258c7a")),
    "CHACHA20": (Parsed("CHACHA20"), ("61707865", "3320646e", "79622d32", "6b206574")),
    "AES": (Parsed("AES"), ("c66363a5", "f87c7c84", "ee777799", "f67b7b8d")),
    "CAMELLIA": (Parsed("CAMELLIA"), ("a09e667f3bcc908b", "b67ae8584caa73b2", "c6ef372fe94f82be")),
}

#: algorithm -> first entries of a byte table; the whole run has to occur in order
TABLES: tuple[tuple[Parsed, str], ...] = (
    (Parsed("AES"), "637c777bf26b6fc5"),
    (Parsed("AES"), "52096ad53036a538"),
    (Parsed("MD2", _HASH), "292e43c9a2d87c01"),
    (Parsed("RC2"), "d978f9c419ddb5ed"),
    (Parsed("SM4"), "d690e9fecce13db7"),
    (Parsed("CAMELLIA"), "70822cecb327c0e5"),
    (Parsed("DES"), "3a322a221a120a02"),  # initial permutation: 58, 50, 42, 34, ...
    (Parsed("DES"), "0e040d01020f0b08"),  # S-box 1: 14, 4, 13, 1, ...
)

#: long numbers that define a curve: generator, prime or coefficient
CURVES: dict[str, Parsed] = {
    "6b17d1f2e12c4247f8bce6e563a440f2": Parsed("ECDSA", curve="P-256"),
    "5ac635d8aa3a93e7b3ebbd55769886bc": Parsed("ECDSA", curve="P-256"),
    "ffffffff00000001000000000000000000000000ffffffff": Parsed("ECDSA", curve="P-256"),
    "79be667ef9dcbbac55a06295ce870b07": Parsed("ECDSA", curve="secp256k1"),
    "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f": Parsed(
        "ECDSA", curve="secp256k1"
    ),
    "aa87ca22be8b05378eb1c71ef320ad74": Parsed("ECDSA", curve="P-384"),
    "00c6858e06b70404e9cd9e3ecb662395": Parsed("ECDSA", curve="P-521"),
    "216936d3cd6e53fec0a4e231fdd6dc5c": Parsed("EDDSA", _SIG, curve="Ed25519"),
    "7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed": Parsed(
        "ECDH", _KEX, curve="X25519"
    ),
}

#: every prime of RFC 2409 and RFC 3526 starts like this
MODP_START = "ffffffffffffffffc90fdaa22168c234c4c6628b80dc1cd1"
_MODP_SIZES = (768, 1024, 1536, 2048, 3072, 4096, 6144, 8192)

CHACHA_TEXT = "expand 32-byte k"

_EXTENSIONS = frozenset(
    {
        ".py", ".pyw", ".java", ".kt", ".kts", ".scala", ".js", ".jsx", ".ts", ".tsx", ".mjs",
        ".cjs", ".go", ".c", ".h", ".cpp", ".cc", ".cxx", ".hpp", ".hh", ".hxx", ".rs", ".cs",
        ".rb", ".php", ".swift", ".m", ".mm", ".dart", ".lua", ".pl", ".pm", ".vb", ".ps1", ".s",
        ".asm", ".v", ".sv", ".vhd", ".sol", ".zig", ".nim", ".ml", ".hs", ".ex", ".exs", ".erl",
        ".jl", ".pas", ".f90", ".cu", ".cl", ".metal", ".wat",
    }
)  # fmt: skip
_HASH_COMMENTS = frozenset(
    {".py", ".pyw", ".rb", ".pl", ".pm", ".ps1", ".ex", ".exs", ".jl", ".nim"}
)

_SUFFIX = r"(?:[uUlLnN]+|_?[ui](?:8|16|32|64))?"


#: a hexadecimal or decimal number long enough to be a round constant
_NUMBER = re.compile(r"[0-9a-fA-F]{7,20}")


def _word_index() -> dict[str, tuple[str, str]]:
    """Spelling of a constant, in hex or decimal -> (algorithm, constant)."""
    index = {}
    for name, (_, words) in WORDS.items():
        for word in words:
            number = int(word, 16)
            index[word] = index[str(number)] = (name, word)
            if len(word) == 8 and number >= 1 << 31:
                index[str((1 << 32) - number)] = (name, word)  # Java writes -680876936
    return index


_WORD_OF = _word_index()


def _table_pattern(table: str) -> str:
    """A byte table as a list of numbers, as escapes, or as one hex string."""
    values = list(bytes.fromhex(table))
    listed = r"\s*+,\s*".join(rf"(?:0x0?{v:x}|{v}){_SUFFIX}" for v in values)
    escaped = "".join(rf"\\x{v:02x}" for v in values)
    return rf"(?<![\w.]){listed}(?![\w.])|{escaped}|{table}"


def _table_start(table: str) -> str:
    """The first two entries: a cheap test that avoids the full pattern on most files."""
    a, b = bytes.fromhex(table)[:2]
    return rf"{a}{_SUFFIX}\s*+,\s*{b}\D|0x0?{a:x}{_SUFFIX}\s*+,\s*+0x0?{b:x}\b|\\x{a:02x}\\x{b:02x}|{table}"


_TABLE_STARTS = [re.compile(_table_start(table)) for _, table in TABLES]
_TABLE = re.compile(
    "|".join(f"(?P<t{i}>{_table_pattern(table)})" for i, (_, table) in enumerate(TABLES)), re.I
)
_HEX_RUN = re.compile(r"[0-9a-fA-F]{24,}(?:[\s\"'+\\:,.xuUlL_]{1,40}[0-9a-fA-F]{8,})*")
_CURVE_25519 = re.compile(
    r"\b2\s*+(?:\*\*|\^)\s*+255\s*+-\s*+19\b|\b1n?\s*+<<\s*+255n?\s*+\)?\s*+-\s*+19n?\b"
    r"|578960446186580977117854925043439539266349923328202820197287920039565648199(?:49)?"
)

# -- shapes -----------------------------------------------------------------

#: j = (j + S[i] + key[i % n]) % 256, in either order and any syntax; with a
#: byte-sized ``j`` there is no visible ``% 256``
_RC4 = re.compile(
    r"(?<![\w$])(?P<j>[\w$]{1,64})\s*+(?:=\s*+\(*\s*+(?:int\()?\s*+(?P=j)\s*+\+|\+=)\s*+\(?\s*+(?:"
    r"[\w$.]+\[\s*+(?P<i>[\w$]+)\s*+\][^;\n+]{0,24}\+\s*[^;\n%]{0,48}[\[(]\s*+(?P=i)\s*+%"
    r"|[\w$.]+[\[(]\s*+(?P<k>[\w$]+)\s*+%[^;\n+]{0,48}\+\s*+[\w$.]+\[\s*+(?P=k)\s*+\])",
    re.I,
)
_RC4_HINT = re.compile(r"\+=?\s*[^;\n]{0,40}[\[(]\s*+[\w$]+\s*+%")
_TEA_DELTA = re.compile(
    r"(?<![\w.])(?:0x9e3779b9|2654435769|-?0x61c88647|-?1640531527)(?:[uUlLnN]+|_?[ui]32)?(?!\w)",
    re.I,
)
_TEA_HINT = re.compile(r"9[eE]3779[bB]9|2654435769|61[cC]88647|1640531527")
_SHIFT_4 = re.compile(r"<<\s*+4\b")
_SHIFT_5 = re.compile(r">>>?\s*+5\b")
_XTIME = re.compile(r"<<\s*+1\b[^;\n]{0,60}0x1?1b\b|0x1?1b\b[^;\n]{0,60}<<\s*+1\b", re.I)
_AFFINE = re.compile(r"\^\s*+0x63\b|\b0x63\s*+\^", re.I)
_MODULAR_POWER = re.compile(
    r"(?<![\w$.])pow\s*+\(\s*(?P<base>[^,()]{1,40}),\s*[^,()]{1,60},\s*[^,()]{1,40}\)"
    r"|(?<![\w$])(?P<owner>[\w$]{1,64})\s*+\.\s*+modPow\s*+\("
    r"|\b(?:BigInteger\.ModPow|BN_mod_exp\w*|mpz_powm\w*|powmod|mod_?pow|mod_?exp|bcpowmod"
    r"|gmp_powm)\s*+\(\s*+(?P<first>[\w$.]+)?"
    r"|\.\s*+(?:modpow|Exp)\s*+\([^,()]{1,40},[^,()]{1,40}",
)
_POWER_WORD = re.compile(r"[Pp]ow\w*\s*+\(|[Mm]od_?[Ee]xp|\.Exp\(", re.ASCII)
_MINUS_ONE = re.compile(r"-\s*+1n?\s*+\)\s*+\*\s*+\(|\.subtract\(")
_TOTIENT = re.compile(
    r"\(\s*+\*?(?P<p>[\w$.]+)\s*+-\s*+1n?\s*+\)\s*+\*\s*+\(\s*+\*?(?P<q>[\w$.]+)\s*+-\s*+1n?\s*+\)"
    r"|(?<![\w$])(?P<a>[\w$]{1,64})\.subtract\(\s*+(?:BigInteger\.)?ONE\s*+\)\s*+\.multiply\(\s*+(?P<b>[\w$]+)"
    r"\.subtract\(\s*+(?:BigInteger\.)?ONE\s*+\)\s*+\)"
)
_EXPONENT = re.compile(r"(?<![\w.])(?:65537|0x0*10001)(?:[uUlLnN]+)?(?!\w)", re.I)
_E_NAME = re.compile(r"(?<![\w.])([A-Za-z_]\w*)\s*+:?=\s*+(?:65537|0x0*10001)\b")
_GENERATOR = re.compile(r"^(?:self\.|this\.)?(?:g|gen|generator|dh_?g|base_?g)$", re.I)

_NEAR = 1500


class PrimitivesDetector(Detector):
    """Recognizes cryptographic algorithms implemented in the scanned source itself."""

    name = "primitives"

    def applies_to(self, path: PurePath) -> bool:
        return path.suffix.lower() in _EXTENSIONS

    def detect(self, path: PurePath, content: str) -> Iterable[CryptoAsset]:
        content = tame(content)
        style = "hash" if path.suffix.lower() in _HASH_COMMENTS else "c"
        src = Source(content, style)
        out = Reporter(path, src.raw_lines, self.name)
        self._words(src, out)
        self._tables(src, out)
        self._long_numbers(src, out)
        self._shapes(src, out)
        return out.assets

    @staticmethod
    def _report(src: Source, out: Reporter, offset: int, parsed: Parsed, why: str) -> None:
        note = f"own implementation, recognized by {why}"
        out.add(src.line_of(offset), parsed, note=note)

    def _words(self, src: Source, out: Reporter) -> None:
        found: dict[str, dict[str, int]] = {}
        for m in _NUMBER.finditer(src.code):
            known = _WORD_OF.get(m.group().lower())
            if known is None:
                continue
            name, word = known
            found.setdefault(name, {}).setdefault(word, m.start())
        shared = found.get("SHA-1", {})
        if shared and "ca62c1d6" not in shared:
            # MD4 and RIPEMD-160 use the first SHA-1 constants, but not the last
            if len(shared) == 2 and {"6ed9eba1", "5a827999"} == set(shared):
                offset = min(shared.values())
                self._report(src, out, offset, Parsed("MD4", _HASH), "its round constants")
            del found["SHA-1"]
        for name, words in found.items():
            if len(words) >= 2:
                offset = min(words.values())
                self._report(src, out, offset, WORDS[name][0], "its round constants")
        text = src.code.find(CHACHA_TEXT)
        if text >= 0 and len(found.get("CHACHA20", {})) < 2:
            self._report(src, out, text, WORDS["CHACHA20"][0], "its constant text")

    def _tables(self, src: Source, out: Reporter) -> None:
        seen: set[str] = set()
        lowered = src.code.lower()
        if not any(start.search(lowered) for start in _TABLE_STARTS):
            return
        for m in _TABLE.finditer(src.code):
            parsed = TABLES[int(str(m.lastgroup)[1:])][0]
            if parsed.algorithm not in seen:
                seen.add(parsed.algorithm)
                self._report(src, out, m.start(), parsed, "its substitution table")

    def _long_numbers(self, src: Source, out: Reporter) -> None:
        seen = set()
        for m in _HEX_RUN.finditer(src.code):
            digits = re.sub(r"0[xX]|[^0-9a-fA-F]", "", m.group()).lower().lstrip("0")
            if digits.startswith(MODP_START):
                bits = len(digits) * 4
                size = max((s for s in _MODP_SIZES if s <= bits), default=None)
                self._report(
                    src, out, m.start(), Parsed("DH", _KEX, key_size=size), "an RFC 3526 prime"
                )
                continue
            for number, parsed in CURVES.items():
                key = (parsed.algorithm, parsed.curve)
                if number.lstrip("0") in digits and key not in seen:
                    seen.add(key)
                    self._report(src, out, m.start(), parsed, "the parameters of the curve")
        has_prime = "255" in src.code or "578960446" in src.code
        m25519 = _CURVE_25519.search(src.code) if has_prime else None
        if m25519 and not seen & {("ECDH", "X25519"), ("EDDSA", "Ed25519")}:
            signs = re.search(r"ed25519|eddsa", src.code, re.I)
            parsed = (
                Parsed("EDDSA", _SIG, curve="Ed25519")
                if signs
                else Parsed("ECDH", _KEX, curve="X25519")
            )
            self._report(src, out, m25519.start(), parsed, "the prime of the curve")

    def _shapes(self, src: Source, out: Reporter) -> None:
        code = src.code
        rc4 = _RC4.search(code) if _RC4_HINT.search(code) else None
        if rc4:
            self._report(src, out, rc4.start(), Parsed("RC4"), "its key schedule")
        for m in _TEA_DELTA.finditer(code) if _TEA_HINT.search(code) else []:
            near = code[max(0, m.start() - _NEAR) : m.end() + _NEAR]
            if _SHIFT_4.search(near) and _SHIFT_5.search(near):
                self._report(src, out, m.start(), Parsed("TEA"), "its constant and shifts")
                break
        doubling = _XTIME.search(code) if _AFFINE.search(code) else None
        if doubling:
            self._report(src, out, doubling.start(), Parsed("AES"), "its field arithmetic")
        self._textbook(src, out)

    def _textbook(self, src: Source, out: Reporter) -> None:
        """RSA and Diffie-Hellman written with bare modular powers."""
        powers = list(_MODULAR_POWER.finditer(src.code)) if _POWER_WORD.search(src.code) else []
        totient = _TOTIENT.search(src.code) if _MINUS_ONE.search(src.code) else None
        distinct = totient is not None and (
            (totient.group("p") or totient.group("a")) != (totient.group("q") or totient.group("b"))
        )
        if totient and distinct and (powers or _EXPONENT.search(src.code)):
            why = "(p-1)*(q-1) and modular powers"
            self._report(src, out, totient.start(), Parsed("RSA"), why)
            return
        names = set(_E_NAME.findall(src.code)) if powers and "65537" in src.code else set()
        named = "|".join(re.escape(n) for n in sorted(names))
        for m in powers:
            call = src.code[m.start() : m.end() + 60].split("\n")[0].split(";")[0]
            if re.search(rf"(?<![\w.])(?:65537|0x0*10001{'|' + named if named else ''})\b", call):
                note = "own implementation? modular power with the exponent 65537"
                line = src.line_of(m.start())
                out.add(line, "RSA", note=note, confidence=Confidence.LOW)
                return
        for m in powers:
            base = m.group("base") or m.group("owner") or m.group("first") or ""
            if _GENERATOR.match(base.strip()):
                note = "own implementation? modular power of a generator"
                line = src.line_of(m.start())
                out.add(line, "DH", family=_KEX, note=note, confidence=Confidence.LOW)
                return
