"""Python detector: AST-aware matching of crypto usage, regex fallback for the rest.

Recognizes the stdlib (``hashlib``, ``hmac``, ``ssl``), pyca ``cryptography``
(hazmat primitives and AEAD classes), and PyCryptodome (``Crypto``/
``Cryptodome``). AST matches are HIGH confidence; algorithm strings parsed
out of ``ssl.set_ciphers`` are MEDIUM. Python 2 and slightly broken files are
repaired first (``python_repair``); token scans of what is still unparseable
are LOW.

Names are followed through module-local indirection: import aliases, constants,
class attributes, dictionary entries, default arguments and the arguments a
file passes to its own functions.

Deliberate scope limits (documented in README Limitations): algorithms chosen
at runtime (``hashlib.new(user_choice)``) and key sizes that only exist at
runtime cannot be seen statically; names assembled from constants can
(``python_fold``). AES with an undeterminable key size is
reported as bare ``AES``. Protocol constants are reported only below TLS 1.2.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterable
from pathlib import PurePath
from typing import Any

from pqsift.core.models import Confidence, CryptoAsset, Family
from pqsift.detectors import python_repair
from pqsift.detectors.base import (
    Detector,
    Reporter,
    SharedConstants,
    regex_fallback_scan,
    rsa_usage,
)
from pqsift.detectors.python_fold import Folder
from pqsift.rules.names import (
    Parsed,
    canonical_curve,
    canonical_digest,
    parse,
    parse_post_quantum,
)

#: hashlib constructor name -> canonical algorithm
HASHLIB_FUNCS = {
    "md5": "MD5",
    "sha1": "SHA-1",
    "sha224": "SHA-224",
    "sha256": "SHA-256",
    "sha384": "SHA-384",
    "sha512": "SHA-512",
    "sha3_224": "SHA-3",
    "sha3_256": "SHA-3",
    "sha3_384": "SHA-3",
    "sha3_512": "SHA-3",
    "shake_128": "SHA-3",
    "shake_256": "SHA-3",
    "blake2b": "BLAKE2",
    "blake2s": "BLAKE2",
}

#: PyCryptodome cipher module -> (canonical algorithm, fixed key bits or None)
_PYCRYPTODOME_CIPHERS = {
    "AES": ("AES", None),
    "DES": ("DES", 64),
    "DES3": ("3DES", None),
    "ARC4": ("RC4", None),
    "Blowfish": ("BLOWFISH", None),
    "ChaCha20": ("CHACHA20", 256),
    "ChaCha20_Poly1305": ("CHACHA20", 256),
    "Salsa20": ("CHACHA20", 256),
}

_PYCRYPTODOME_HASHES = {
    "MD5": "MD5",
    "MD2": "MD2",
    "MD4": "MD4",
    "SHA1": "SHA-1",
    "SHA224": "SHA-224",
    "SHA256": "SHA-256",
    "SHA384": "SHA-384",
    "SHA512": "SHA-512",
    "SHA3_256": "SHA-3",
    "SHA3_512": "SHA-3",
    "BLAKE2b": "BLAKE2",
    "BLAKE2s": "BLAKE2",
}

#: ssl module protocol constants worth flagging (below TLS 1.2)
_SSL_PROTOCOL_ATTRS = {
    "ssl.PROTOCOL_SSLv2": "SSL-2.0",
    "ssl.PROTOCOL_SSLv3": "SSL-3.0",
    "ssl.PROTOCOL_TLSv1": "TLS-1.0",
    "ssl.PROTOCOL_TLSv1_1": "TLS-1.1",
    "ssl.TLSVersion.SSLv3": "SSL-3.0",
    "ssl.TLSVersion.TLSv1": "TLS-1.0",
    "ssl.TLSVersion.TLSv1_1": "TLS-1.1",
}

#: weak tokens inside OpenSSL cipher-suite strings (ssl.set_ciphers)
_CIPHER_SUITE_TOKENS = {
    "RC4": "RC4",
    "3DES": "3DES",
    "DES-CBC3": "3DES",
    "DES": "DES",
    "MD5": "MD5",
    "NULL": None,  # matched but has no algorithm entry; skipped
}


#: module prefixes whose names are worth following through assignments
_CRYPTO_ROOTS = ("hashlib.", "hmac.", "ssl.", "cryptography.", "Crypto.", "Cryptodome.", "nacl.")

#: constructions that take a hash as a parameter: the hash is their digest
_DIGEST_TAKERS = {
    "PBKDF2HMAC": ("PBKDF2", Family.KDF),
    "HKDF": ("HKDF", Family.KDF),
    "HKDFExpand": ("HKDF", Family.KDF),
    "HMAC": ("HMAC", Family.MAC),
}
_DJANGO_HASHER = re.compile(r"django\.contrib\.auth\.hashers\.(\w+)PasswordHasher")
_DJANGO_HASHERS = {
    "PBKDF2": Parsed("PBKDF2", Family.KDF, digest="SHA-256"),
    "PBKDF2SHA1": Parsed("PBKDF2", Family.KDF, digest="SHA-1"),
    "Argon2": Parsed("ARGON2", Family.KDF),
    "BCryptSHA256": Parsed("BCRYPT", Family.KDF),
    "BCrypt": Parsed("BCRYPT", Family.KDF),
    "Scrypt": Parsed("SCRYPT", Family.KDF),
    "MD5": Parsed("MD5", Family.HASH),
    "UnsaltedMD5": Parsed("MD5", Family.HASH),
    "SHA1": Parsed("SHA-1", Family.HASH),
    "UnsaltedSHA1": Parsed("SHA-1", Family.HASH),
}
_PADDINGS = frozenset({"OAEP", "MGF1", "PSS"})

#: other libraries: resolved call -> what it is
_LIBRARY_CALLS = {
    "nacl.public.PrivateKey.generate": Parsed("ECDH", Family.KEY_EXCHANGE, curve="X25519"),
    "nacl.public.Box": Parsed("ECDH", Family.KEY_EXCHANGE, curve="X25519"),
    "nacl.public.SealedBox": Parsed("ECDH", Family.KEY_EXCHANGE, curve="X25519"),
    "nacl.signing.SigningKey.generate": Parsed("EDDSA", Family.SIGNATURE, curve="Ed25519"),
    "nacl.signing.SigningKey": Parsed("EDDSA", Family.SIGNATURE, curve="Ed25519"),
    "nacl.secret.SecretBox": Parsed("CHACHA20", key_size=256),
    "paramiko.ECDSAKey.generate": Parsed("ECDSA", Family.SIGNATURE),
    "paramiko.DSSKey.generate": Parsed("DSA", Family.SIGNATURE),
    **{
        f"M2Crypto.{kind}.{call}": Parsed(kind, Family.SIGNATURE if kind != "RSA" else None)
        for kind in ("RSA", "DSA")
        for call in ("load_key", "load_key_string", "load_key_bio", "load_pub_key", "gen_key")
        + ("load_pub_key_bio", "new_pub_key")
    },
}
_JOSE_MODULES = re.compile(r"(?:^|\.)(?:jwt|jws|jwe|jose|authlib|jwcrypto)(?:\.|$)")
_RANDOM_BYTES = ("os.urandom", "secrets.token_bytes", "Crypto.Random.get_random_bytes")
_MAX_VALUES = 4

#: things that return a module: ``importlib.import_module("hashlib")``
_IMPORTERS = frozenset({"importlib.import_module", "import_module", "__import__"})
_MODULES = tuple(root.rstrip(".") for root in _CRYPTO_ROOTS)


_RELEVANT = frozenset(
    {
        ast.Import, ast.ImportFrom, ast.Assign, ast.AnnAssign, ast.AugAssign, ast.NamedExpr,
        ast.FunctionDef, ast.AsyncFunctionDef, ast.arguments, ast.Return, ast.Call, ast.Attribute,
        ast.Dict, ast.List, ast.Tuple, ast.Set,
    }
)  # fmt: skip


class PythonDetector(Detector):
    """AST-based detector for Python source files."""

    name = "python"
    learns_constants = True

    def applies_to(self, path: PurePath) -> bool:
        return path.suffix in (".py", ".pyw")

    def detect(self, path: PurePath, content: str) -> Iterable[CryptoAsset]:
        try:
            tree: ast.AST = ast.parse(content)
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            repaired, dropped = python_repair.parse(content)
            if repaired is None:
                self.problems.append("not valid Python: searched for algorithm names only")
                yield from regex_fallback_scan(path, content, self.name)
                return
            tree = repaired
            if dropped:
                shown = ", ".join(map(str, dropped[:5])) + (" ..." if len(dropped) > 5 else "")
                self.problems.append(f"not valid Python: line {shown} not read")
                left = {n: line for n, line in enumerate(content.splitlines(), 1) if n in dropped}
                last = max(left, default=0)
                only = "\n".join(left.get(n, "") for n in range(1, last + 1))
                yield from regex_fallback_scan(path, only, self.name)
        yield from _Scanner(path, content, self.shared).scan(tree)


class _Scanner:
    """Single-file scan state: names, constants, key sizes, consumed nodes."""

    def __init__(self, path: PurePath, content: str, shared: SharedConstants) -> None:
        self.shared = shared
        self.content = content
        self.out = Reporter(path, content.splitlines(), "python", Confidence.HIGH)
        self.aliases: dict[str, str] = {}
        self.symbols: dict[str, set[str]] = {}  # local name -> crypto names it stands for
        self.constants: dict[str, set[str | int]] = {}  # local name -> literal values
        self.key_bits: dict[str, int] = {}  # variable name -> inferred key bits
        self.consumed: set[int] = set()  # id() of nodes already folded in
        self.partials: dict[str, ast.Call] = {}  # name -> functools.partial(...) call
        self.fold = Folder(self._dotted)

    # -- name resolution ----------------------------------------------------

    def _collect_imports(self, nodes: list[ast.AST]) -> None:
        for node in nodes:
            if isinstance(node, ast.Import):
                for a in node.names:
                    self.aliases[a.asname or a.name.split(".")[0]] = (
                        a.name if a.asname else a.name.split(".")[0]
                    )
            elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                for a in node.names:
                    self.aliases[a.asname or a.name] = f"{node.module}.{a.name}"
                self._post_quantum_import(node)

    def _post_quantum_import(self, node: ast.ImportFrom) -> None:
        """``from pqcrypto.kem.mlkem768 import encrypt``: the module names the algorithm."""
        if str(node.module).startswith("cryptography."):
            return  # its calls are recognized precisely
        for name in [str(node.module).rsplit(".", 1)[-1], *(a.name for a in node.names)]:
            for parsed in parse(name):
                if parsed.algorithm in ("ML-KEM", "ML-DSA", "SLH-DSA", "FALCON"):
                    self._emit(node, parsed, note=f"imported from '{node.module}'")

    def _resolve(self, node: ast.expr) -> str:
        """Full dotted path for a name, following imports and local indirection."""
        if isinstance(node, ast.Call):  # getattr(hashlib, NAME)
            if self._dotted(node.func) == "getattr" and len(node.args) >= 2:
                names = self._strings(node.args[1])
                owner = self._dotted(node.args[0]) or self._module(node.args[0])
                return f"{owner}.{names[0]}" if owner and len(names) == 1 else ""
        if isinstance(node, ast.Subscript):  # vars(hashlib)["md5"], {"a": hashlib.md5}["a"]
            return self._from_table(node)
        dotted = self._dotted(node)
        if dotted.startswith(_CRYPTO_ROOTS):
            return dotted
        key = self._key(node)
        targets = self.symbols.get(key, set()) if key else set()
        return next(iter(targets)) if len(targets) == 1 else dotted

    def _dotted(self, node: ast.expr) -> str:
        parts: list[str] = []
        cur = node
        while isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
        if isinstance(cur, ast.Name):
            parts.append(self.aliases.get(cur.id, cur.id))
        else:
            module = self._module(cur) if parts else ""
            if not module:
                return ""
            parts.append(module)
        return ".".join(reversed(parts))

    def _module(self, node: ast.expr) -> str:
        """The module (or member of one) an expression fetches by name, if known."""
        name: ast.expr | None = None
        if isinstance(node, ast.Call) and node.args:
            called = self._dotted(node.func)
            if called in _IMPORTERS:
                name = node.args[0]
            elif called == "getattr" and len(node.args) >= 2:
                owner = self._dotted(node.args[0]) or self._module(node.args[0])
                attribute = self._strings(node.args[1])
                return f"{owner}.{attribute[0]}" if owner and len(attribute) == 1 else ""
        elif isinstance(node, ast.Subscript) and self._dotted(node.value) == "sys.modules":
            name = node.slice
        found = self._strings(name)
        return found[0] if len(found) == 1 and re.fullmatch(r"[\w.]+", found[0]) else ""

    def _from_table(self, node: ast.Subscript) -> str:
        table, names = node.value, self._strings(node.slice)
        if len(names) != 1:
            return ""
        if isinstance(table, ast.Call) and self._dotted(table.func) == "vars" and table.args:
            return f"{self._dotted(table.args[0])}.{names[0]}"
        if isinstance(table, ast.Attribute) and table.attr == "__dict__":
            return f"{self._dotted(table.value)}.{names[0]}"
        targets = self.symbols.get(names[0], set())
        return next(iter(targets)) if len(targets) == 1 else ""

    @staticmethod
    def _key(node: ast.expr) -> str | None:
        """The local name an expression reads: ``X``, ``Cfg.X``, ``CFG["X"]``, ``CFG.get("X")``."""
        if isinstance(node, ast.Name):
            return node.id
        if isinstance(node, ast.Attribute):
            return _Scanner._key(node.value) if node.attr == "value" else node.attr
        index: ast.expr | None = None
        if isinstance(node, ast.Subscript):
            index = node.slice
        elif (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "get"
            and node.args
        ):
            index = node.args[0]
        if isinstance(index, ast.Constant):
            if isinstance(index.value, str):
                return index.value
            if isinstance(node, ast.Subscript):
                return _Scanner._key(node.value)
        return None

    def _values(self, node: ast.expr | None) -> list[str | int]:
        """Literal values an expression can take; empty when unknown."""
        if node is None:
            return []
        built_up = isinstance(node, ast.Name) and self.fold.is_built_up(node.id)
        found = [] if built_up else self._known_values(node)
        if not found:
            folded = self.fold.value(node)
            return [folded] if folded is not None and folded != "" else []
        return found

    def _known_values(self, node: ast.expr) -> list[str | int]:
        if isinstance(node, ast.Constant) and isinstance(node.value, (str, int)):
            return [node.value]
        if isinstance(node, (ast.JoinedStr, ast.BinOp)):
            text = self._text(node)
            return [text] if text else []
        if isinstance(node, ast.IfExp):
            return self._values(node.body) + self._values(node.orelse)
        if isinstance(node, ast.BoolOp):
            return [v for item in node.values[:_MAX_VALUES] for v in self._values(item)]
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if node.func.attr in ("lower", "upper", "strip") and not node.args:
                return self._values(node.func.value)
            if node.func.attr in ("getenv", "get") and len(node.args) == 2:
                default = self._values(node.args[1])
                key = self._key(node)
                return default or sorted(self.constants.get(key or "", set()), key=str)
        key = self._key(node)
        values = self.constants.get(key, set()) if key else set()
        if key and not values:
            known = self.shared.get(key)
            return [known] if known is not None else []
        return sorted(values, key=str) if len(values) <= _MAX_VALUES else []

    def _text(self, node: ast.expr) -> str | None:
        """An f-string or ``+`` concatenation, when every part is known."""
        if isinstance(node, ast.JoinedStr):
            parts: list[ast.expr] = list(node.values)
        elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            parts = [node.left, node.right]
        elif isinstance(node, ast.FormattedValue):
            parts = [node.value]
        elif isinstance(node, ast.BinOp):
            return None  # arithmetic, or % formatting
        else:
            values = self._values(node)
            return str(values[0]) if len(values) == 1 else None
        texts = [self._text(part) for part in parts]
        return "".join(t for t in texts if t) if None not in texts else None

    def _strings(self, node: ast.expr | None) -> list[str]:
        return [v for v in self._values(node) if isinstance(v, str)]

    def _integer(self, node: ast.expr | None) -> int | None:
        found = [v for v in self._values(node) if isinstance(v, int) and not isinstance(v, bool)]
        return found[0] if len(found) == 1 else None

    @staticmethod
    def _argument(node: ast.Call, keyword: str, position: int | None = None) -> ast.expr | None:
        for kw in node.keywords:
            if kw.arg == keyword:
                return kw.value
        if position is not None and len(node.args) > position:
            return node.args[position]
        return None

    def _learn(self, name: str, value: ast.expr) -> None:
        """Remember what a local name stands for, if it is a literal or a crypto name."""
        if isinstance(value, (ast.Tuple, ast.List)):
            for item in value.elts[:_MAX_VALUES]:
                self._learn(name, item)
        elif isinstance(value, ast.Constant) and isinstance(value.value, (str, int)):
            self.constants.setdefault(name, set()).add(value.value)
        elif isinstance(value, (ast.JoinedStr, ast.BinOp)):
            text = self._text(value)
            if text:
                self.constants.setdefault(name, set()).add(text)
        elif isinstance(value, (ast.Name, ast.Attribute)):
            dotted = self._dotted(value)
            if dotted.startswith(_CRYPTO_ROOTS):
                self.symbols.setdefault(name, set()).add(dotted)
        elif isinstance(value, (ast.Call, ast.Subscript)):
            self._learn_dynamic(name, value)

    def _learn_dynamic(self, name: str, value: ast.Call | ast.Subscript) -> None:
        """``h = import_module("hashlib")``, ``f = getattr(h, "md5")``, ``partial(f, ...)``."""
        module = self._module(value)
        if module.startswith(_CRYPTO_ROOTS):
            self.symbols.setdefault(name, set()).add(module)
        elif module in _MODULES:
            self.aliases.setdefault(name, module)
        elif isinstance(value, ast.Subscript):
            target = self._from_table(value)
            if target.startswith(_CRYPTO_ROOTS):
                self.symbols.setdefault(name, set()).add(target)
        elif self._dotted(value.func) in ("functools.partial", "partial") and value.args:
            self.partials[name] = value

    # -- key-size inference (simple, module-local) ---------------------------

    def _infer_bits(self, node: ast.expr) -> int | None:
        """Best-effort key size in bits for an expression, else None."""
        if isinstance(node, ast.Constant) and isinstance(node.value, bytes):
            return len(node.value) * 8
        if isinstance(node, ast.Name):
            return self.key_bits.get(node.id)
        if isinstance(node, ast.Call):
            dotted = self._resolve(node.func)
            if dotted in _RANDOM_BYTES:
                length = self._integer(node.args[0]) if node.args else None
                return length * 8 if length else None
            if dotted.endswith(".generate_key"):
                if "ChaCha20Poly1305" in dotted:
                    return 256
                return self._integer(self._argument(node, "bit_length", 0))
        return None

    def _collect_definitions(self, nodes: list[ast.AST]) -> None:
        """Record constants, crypto aliases, defaults and locally passed arguments."""
        functions: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {}
        calls: list[ast.Call] = []
        for node in nodes:
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    name = (
                        self._key(target) if isinstance(target, (ast.Name, ast.Attribute)) else None
                    )
                    if name:
                        self._learn(name, node.value)
            elif isinstance(node, ast.AnnAssign) and node.value is not None:
                name = self._key(node.target)
                if name:
                    self._learn(name, node.value)
            elif isinstance(node, ast.Dict):
                for key, value in zip(node.keys, node.values, strict=True):
                    if isinstance(key, ast.Constant) and isinstance(key.value, str):
                        self._learn(key.value, value)
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                functions[node.name] = node
                positional = node.args.posonlyargs + node.args.args
                for arg, default in zip(
                    reversed(positional), reversed(node.args.defaults), strict=False
                ):
                    self._learn(arg.arg, default)
                for arg, kw_default in zip(
                    node.args.kwonlyargs, node.args.kw_defaults, strict=True
                ):
                    if kw_default is not None:
                        self._learn(arg.arg, kw_default)
            elif isinstance(node, ast.Call):
                calls.append(node)
        for call in calls:
            called = functions.get(self._key(call.func) or "")
            if called is None:
                continue
            names = [a.arg for a in called.args.posonlyargs + called.args.args]
            if names and names[0] in ("self", "cls"):
                names = names[1:]
            for parameter, value in zip(names, call.args, strict=False):
                self._learn(parameter, value)
            for kw in call.keywords:
                if kw.arg:
                    self._learn(kw.arg, kw.value)
        for node in nodes:
            if isinstance(node, ast.Assign) and len(node.targets) == 1:
                target = node.targets[0]
                bits = self._infer_bits(node.value) if isinstance(target, ast.Name) else None
                if bits is not None and isinstance(target, ast.Name):
                    self.key_bits[target.id] = bits

    # -- asset emission -------------------------------------------------------

    def _emit(self, node: ast.AST, parsed: Parsed | str, **details: Any) -> None:
        self.out.add(getattr(node, "lineno", 1), parsed, **details)

    @staticmethod
    def _aes_name(bits: int | None) -> tuple[str, str]:
        """(canonical AES name, note) for an inferred key size."""
        if bits in (128, 192, 256):
            return f"AES-{bits}", ""
        return "AES", "key size not determined from call site"

    # -- the scan -------------------------------------------------------------

    def scan(self, tree: ast.AST) -> list[CryptoAsset]:
        # one walk, and only the node types that matter: this dominates the cost of a scan
        nodes = [node for node in ast.walk(tree) if type(node) in _RELEVANT]
        self._collect_imports(nodes)
        self.fold.collect(nodes)
        self._collect_definitions(nodes)
        for node in nodes:
            for child in self._handed_over(node):
                if id(child) not in self.consumed:
                    self._scan_reference(child)
                self._scan_hasher(child)
            if isinstance(node, ast.Call) and id(node) not in self.consumed:
                self._scan_call(node)
                for child in self._passed_on(node):
                    if id(child) not in self.consumed:
                        self._scan_reference(child)
            elif isinstance(node, ast.Attribute):
                self._scan_attribute(node)
            elif isinstance(node, ast.Dict):
                self._scan_jose_header(node)
        return self.out.assets

    @staticmethod
    def _handed_over(node: ast.AST) -> list[ast.expr]:
        """Expressions that are stored in a table, returned or used as a default."""
        if isinstance(node, ast.Dict):
            return node.values
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            return node.elts
        if isinstance(node, ast.Return) and node.value is not None:
            return [node.value]
        if isinstance(node, ast.arguments):
            return [*node.defaults, *(d for d in node.kw_defaults if d is not None)]
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            # map(hashlib.md5, ...), but not isinstance(x, ...) or partial(...)
            return node.args if node.func.id in ("map", "filter") else []
        return []

    @staticmethod
    def _passed_on(node: ast.Call) -> list[ast.expr]:
        """``verify(path, hash_func=sha256)``: functions given to another function."""
        name = node.func.attr if isinstance(node.func, ast.Attribute) else ""
        name = node.func.id if isinstance(node.func, ast.Name) else name
        if name in ("isinstance", "partial", "map", "filter"):
            return []  # a check, or looked at elsewhere
        return [*node.args, *(k.value for k in node.keywords)]

    def _scan_reference(self, node: ast.expr) -> None:
        """``{"legacy": hashlib.md5}``: the function is used, though not called here."""
        if not isinstance(node, (ast.Attribute, ast.Name)):
            return
        owner, _, name = self._dotted(node).rpartition(".")
        if owner == "hashlib" and name in HASHLIB_FUNCS:
            for parsed in parse(name):
                note = "function handed over without being called here"
                self._emit(node, parsed, confidence=Confidence.MEDIUM, note=note)

    def _scan_hasher(self, node: ast.expr) -> None:
        """``PASSWORD_HASHERS = ["django.contrib.auth.hashers.PBKDF2PasswordHasher"]``."""
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            m = _DJANGO_HASHER.fullmatch(node.value)
            if m:
                parsed = _DJANGO_HASHERS.get(m.group(1))
                if parsed:
                    self._emit(node, parsed, note="Django password hasher")

    def _scan_attribute(self, node: ast.Attribute) -> None:
        protocol = _SSL_PROTOCOL_ATTRS.get(self._dotted(node))
        if protocol:
            self._emit(node, protocol, family=Family.PROTOCOL)

    def _scan_jose_header(self, node: ast.Dict) -> None:
        for key, value in zip(node.keys, node.values, strict=True):
            if isinstance(key, ast.Constant) and key.value == "alg":
                for name in self._strings(value):
                    for parsed in parse(name):
                        if parsed.family in (Family.SIGNATURE, Family.MAC):
                            self._emit(value, parsed)

    def _digest_of(self, node: ast.expr | None) -> str | None:
        """Canonical digest named by ``hashes.SHA256()``, ``hashlib.sha1`` or ``"md5"``."""
        if node is None:
            return None
        self.consumed.add(id(node))
        names = self._strings(node)
        target = node.func if isinstance(node, ast.Call) else node
        dotted = self._resolve(target)
        if dotted.startswith(_CRYPTO_ROOTS):
            names = [dotted.removesuffix(".new").rsplit(".", 1)[-1]]
        digests = {canonical_digest(name) for name in names} - {None}
        return digests.pop() if len(digests) == 1 else None

    def _scan_call(self, node: ast.Call) -> None:  # noqa: C901
        node = self._with_partial(node)
        dotted = self._resolve(node.func)
        if not dotted:
            return
        tail = dotted.rsplit(".", 1)[-1]
        hasher = _DJANGO_HASHER.fullmatch(dotted)
        if hasher and hasher.group(1) in _DJANGO_HASHERS:
            self._emit(node, _DJANGO_HASHERS[hasher.group(1)], note="Django password hasher")
            return

        # ---- stdlib: hashlib / hmac / ssl ----
        if dotted.startswith("hashlib."):
            self._scan_hashlib(node, tail)
            return
        if dotted in ("hmac.new", "hmac.digest"):
            digest = self._digest_of(self._argument(node, "digestmod", 2))
            self._emit(node, "HMAC", digest=digest, family=Family.MAC)
            return
        if tail == "set_ciphers":
            for value in self._strings(node.args[0] if node.args else None):
                self._scan_cipher_suite_string(node, value)
            return
        if tail == "set_ecdh_curve":
            for value in self._strings(node.args[0] if node.args else None):
                curve = canonical_curve(value)
                self._emit(node, "ECDH", family=Family.KEY_EXCHANGE, curve=curve)
            return

        # ---- constructions parameterized by a hash ----
        if tail in _PADDINGS and ".padding" in dotted:
            for child in ast.walk(node):
                self.consumed.add(id(child))  # OAEP/MGF1/PSS digests are not findings
            return
        if tail in _DIGEST_TAKERS and dotted.startswith("cryptography."):
            algorithm, family = _DIGEST_TAKERS[tail]
            position = 1 if tail == "HMAC" else 0
            digest = self._digest_of(self._argument(node, "algorithm", position))
            self._emit(node, algorithm, digest=digest, family=family)
            return
        if ".hashes." in dotted and dotted.startswith("cryptography."):
            for parsed in parse(tail):
                if parsed.family == Family.HASH:
                    self._emit(node, parsed)
            return

        # ---- JOSE / JWT ----
        if _JOSE_MODULES.search(dotted):
            listed = self._argument(node, "algorithms", 2)
            single = self._argument(node, "algorithm", 2)
            nodes = listed.elts if isinstance(listed, (ast.List, ast.Tuple)) else [listed, single]
            for item in nodes:
                for name in self._strings(item):
                    for parsed in parse(name):
                        if parsed.family in (Family.SIGNATURE, Family.MAC, Family.KEY_EXCHANGE):
                            self._emit(node, parsed)
            return

        # ---- other libraries ----
        known = _LIBRARY_CALLS.get(dotted)
        if known:
            self._emit(node, known)
            return
        if dotted in ("rsa.newkeys", "paramiko.RSAKey.generate"):
            size = self._integer(self._argument(node, "bits", 0))
            self._emit_rsa(node, size)
            return
        if dotted in ("oqs.KeyEncapsulation", "oqs.Signature"):
            family = Family.SIGNATURE if dotted.endswith("Signature") else Family.KEY_EXCHANGE
            for name in self._strings(node.args[0] if node.args else None):
                for parsed in parse_post_quantum(name, family):
                    self._emit(node, parsed)
            return

        # ---- pyca cryptography: asymmetric key generation ----
        if ".asymmetric." in dotted or dotted.startswith(("rsa.", "dsa.", "ec.")):
            self._scan_pyca_asymmetric(node, dotted)
            return

        # ---- pyca cryptography: Cipher(algorithms.X, modes.Y) ----
        if dotted.endswith(".Cipher") and ".ciphers" in dotted:
            self._scan_pyca_cipher(node)
            return
        if ".ciphers.algorithms." in dotted:
            self._scan_pyca_algorithm(node, dotted, mode=None)
            return

        # ---- pyca cryptography: AEAD classes ----
        if ".aead." in dotted:
            self._scan_pyca_aead(node, dotted)
            return

        # ---- pyca cryptography: KDFs ----
        if dotted.endswith((".Scrypt", ".kdf.scrypt.Scrypt")):
            self._emit(node, "SCRYPT")
            return

        # ---- third-party password hashing ----
        if dotted.startswith("argon2.") or dotted.endswith("argon2.PasswordHasher"):
            self._emit(node, "ARGON2")
            return
        if dotted in ("bcrypt.hashpw", "bcrypt.gensalt", "bcrypt.checkpw", "bcrypt.kdf"):
            self._emit(node, "BCRYPT")
            return

        if dotted == "werkzeug.security.generate_password_hash":
            method = self._argument(node, "method", 1)
            names = self._strings(method) if method is not None else ["scrypt"]
            for name in names:
                parts = name.split(":")
                for parsed in parse(parts[0]):
                    digest = canonical_digest(parts[1]) if len(parts) > 1 else None
                    self._emit(node, parsed, digest=digest, note="Werkzeug password hashing")
            return

        # ---- PyCryptodome ----
        if dotted.startswith(("Crypto.", "Cryptodome.")):
            self._scan_pycryptodome(node, dotted)
            return

    def _with_partial(self, node: ast.Call) -> ast.Call:
        """``partial(hashlib.new, "md5")(data)`` read as ``hashlib.new("md5", data)``."""
        partial = self.partials.get(self._key(node.func) or "")
        if isinstance(node.func, ast.Call) and node.func.args:
            if self._dotted(node.func.func) in ("functools.partial", "partial"):
                partial = node.func
        if partial is None:
            return node
        call = ast.Call(
            func=partial.args[0],
            args=[*partial.args[1:], *node.args],
            keywords=[*partial.keywords, *node.keywords],
        )
        return ast.copy_location(call, node)

    def _scan_hashlib(self, node: ast.Call, function: str) -> None:
        security_use = True
        flag = self._argument(node, "usedforsecurity")
        if isinstance(flag, ast.Constant) and flag.value is False:
            security_use = False
        if function in HASHLIB_FUNCS:
            names = [function]
        elif function == "new":
            names = self._strings(self._argument(node, "name", 0))
        elif function == "file_digest":
            chosen = self._argument(node, "digest", 1)
            names = self._strings(chosen)
            if chosen is not None and not names:
                names = [self._resolve(chosen).rsplit(".", 1)[-1]]
        elif function == "pbkdf2_hmac":
            digest = self._digest_of(self._argument(node, "hash_name", 0))
            self._emit(node, "PBKDF2", digest=digest, family=Family.KDF)
            return
        elif function == "scrypt":
            self._emit(node, "SCRYPT")
            return
        else:
            return
        for name in names:
            for parsed in parse(name):
                if parsed.family == Family.HASH:
                    confidence = Confidence.MEDIUM if len(names) > 1 else None
                    self._emit(node, parsed, security_use=security_use, confidence=confidence)

    def _emit_rsa(self, node: ast.Call, size: int | None) -> None:
        family, note = rsa_usage(self.content)
        self._emit(node, "RSA", key_size=size, family=family, note=note)

    def _scan_pyca_asymmetric(self, node: ast.Call, dotted: str) -> None:
        owner = dotted.split(".")[-2] if "." in dotted else ""
        post_quantum = parse(re.sub(r"(?:Private|Public)Key$", "", owner))
        if post_quantum and post_quantum[0].algorithm in ("ML-KEM", "ML-DSA", "SLH-DSA"):
            if dotted.endswith((".generate", "_bytes")):
                self._emit(node, post_quantum[0])
            return
        if "ed25519" in dotted or "ed448" in dotted:
            if dotted.endswith(".generate") or dotted.endswith(".from_private_bytes"):
                self._emit(node, "EDDSA", curve="Ed448" if "ed448" in dotted else "Ed25519")
            return
        if "x25519" in dotted or "x448" in dotted:
            if dotted.endswith(".generate") or dotted.endswith(".from_private_bytes"):
                self._emit(
                    node,
                    "ECDH",
                    family=Family.KEY_EXCHANGE,
                    curve="X448" if "x448" in dotted else "X25519",
                )
            return
        if dotted.endswith("rsa.generate_private_key"):
            self._emit_rsa(node, self._integer(self._argument(node, "key_size", 1)))
            return
        if dotted.endswith(("dsa.generate_private_key", "dsa.generate_parameters")):
            size = self._integer(self._argument(node, "key_size", 0))
            self._emit(node, "DSA", key_size=size)
            return
        if dotted.endswith("ec.generate_private_key"):
            curve = None
            curve_arg: ast.expr | None = node.args[0] if node.args else None
            for kw in node.keywords:
                if kw.arg == "curve":
                    curve_arg = kw.value
            if curve_arg is not None:
                inner = curve_arg.func if isinstance(curve_arg, ast.Call) else curve_arg
                curve_dotted = self._resolve(inner)
                if curve_dotted:
                    name = curve_dotted.rsplit(".", 1)[-1]
                    curve = canonical_curve(name) or (name if name.isupper() else None)
                if isinstance(curve_arg, ast.Call):
                    self.consumed.add(id(curve_arg))
            self._emit(node, "ECDSA", curve=curve)
            return
        if dotted.endswith(".ECDH"):
            self._emit(node, "ECDH")
            return
        if dotted.endswith("dh.generate_parameters") or dotted.endswith("dh.generate_private_key"):
            size = self._integer(self._argument(node, "key_size", 1))
            self._emit(node, "DH", key_size=size)
            return

    def _scan_pyca_cipher(self, node: ast.Call) -> None:
        algorithm_arg = node.args[0] if node.args else None
        mode_arg = node.args[1] if len(node.args) > 1 else None
        for kw in node.keywords:
            if kw.arg == "algorithm":
                algorithm_arg = kw.value
            elif kw.arg == "mode":
                mode_arg = kw.value
        mode = None
        if mode_arg is not None:
            mode_inner = mode_arg.func if isinstance(mode_arg, ast.Call) else mode_arg
            mode_dotted = self._resolve(mode_inner)
            if mode_dotted:
                mode = mode_dotted.rsplit(".", 1)[-1].upper()
            if isinstance(mode_arg, ast.Call):
                self.consumed.add(id(mode_arg))
        if isinstance(algorithm_arg, ast.Call):
            self.consumed.add(id(algorithm_arg))
            algo_dotted = self._resolve(algorithm_arg.func)
            self._scan_pyca_algorithm(algorithm_arg, algo_dotted, mode=mode)

    def _scan_pyca_algorithm(self, node: ast.Call, dotted: str, mode: str | None) -> None:
        cls = dotted.rsplit(".", 1)[-1]
        if cls in ("AES", "AES128", "AES256"):
            if cls == "AES128":
                name, note = "AES-128", ""
            elif cls == "AES256":
                name, note = "AES-256", ""
            else:
                bits = self._infer_bits(node.args[0]) if node.args else None
                name, note = self._aes_name(bits)
            key_size = int(name.split("-")[1]) if "-" in name else None
            self._emit(node, name, key_size=key_size, mode=mode, note=note)
        elif cls == "TripleDES":
            self._emit(node, "3DES", mode=mode)
        elif cls == "Blowfish":
            self._emit(node, "BLOWFISH", mode=mode)
        elif cls in ("ARC4", "RC4"):
            self._emit(node, "RC4", mode=mode)
        elif cls == "ChaCha20":
            self._emit(node, "CHACHA20", key_size=256, mode=mode)

    def _scan_pyca_aead(self, node: ast.Call, dotted: str) -> None:
        if dotted.endswith(".generate_key"):
            # Folded into the constructor via inference, unless the file only makes keys.
            owner = dotted.split(".")[-2]
            if re.search(rf"\b{owner}\s*+\(", self.content) or not owner.startswith("AESGCM"):
                return
            name, note = self._aes_name(self._infer_bits(node))
            self._emit(node, name, mode="GCM", key_size=self._infer_bits(node), note=note)
            return
        cls = dotted.rsplit(".", 1)[-1]
        if cls in ("AESGCM", "AESGCMSIV", "AESCCM", "AESOCB3", "AESSIV"):
            mode = {
                "AESGCM": "GCM",
                "AESGCMSIV": "GCM-SIV",
                "AESCCM": "CCM",
                "AESOCB3": "OCB3",
                "AESSIV": "SIV",
            }[cls]
            bits = self._infer_bits(node.args[0]) if node.args else None
            name, note = self._aes_name(bits)
            key_size = bits if bits in (128, 192, 256) else None
            self._emit(node, name, key_size=key_size, mode=mode, note=note)
        elif cls == "ChaCha20Poly1305":
            self._emit(node, "CHACHA20", key_size=256)

    def _scan_pycryptodome(self, node: ast.Call, dotted: str) -> None:
        parts = dotted.split(".")
        if len(parts) < 3:
            return
        _, section, module = parts[0], parts[1], parts[2]
        tail = parts[-1]
        if section == "Cipher" and module in _PYCRYPTODOME_CIPHERS and tail == "new":
            algorithm, fixed_bits = _PYCRYPTODOME_CIPHERS[module]
            mode = None
            for arg in node.args[1:2]:
                mode_dotted = self._resolve(arg)
                mode_name = mode_dotted.rsplit(".", 1)[-1]
                if mode_name.startswith("MODE_"):
                    mode = mode_name.removeprefix("MODE_")
            bits = fixed_bits
            if algorithm == "AES":
                bits = self._infer_bits(node.args[0]) if node.args else None
                algorithm, note = self._aes_name(bits)
                key_size = bits if bits in (128, 192, 256) else None
                self._emit(node, algorithm, key_size=key_size, mode=mode, note=note)
                return
            self._emit(node, algorithm, key_size=bits, mode=mode)
        elif section == "Hash" and module in _PYCRYPTODOME_HASHES and tail == "new":
            self._emit(node, _PYCRYPTODOME_HASHES[module])
        elif section == "Hash" and module == "HMAC" and tail == "new":
            digest = self._digest_of(self._argument(node, "digestmod"))
            self._emit(node, "HMAC", digest=digest or "MD5", family=Family.MAC)
        elif section == "PublicKey" and tail in ("generate", "construct", "import_key"):
            if module == "RSA":
                size_arg = self._argument(node, "bits", 0) if tail == "generate" else None
                self._emit_rsa(node, self._integer(size_arg))
            elif module == "DSA":
                self._emit(node, "DSA")
            elif module == "ECC":
                names = self._strings(self._argument(node, "curve"))
                for parsed in parse(names[0]) if len(names) == 1 else [Parsed("ECDSA")]:
                    self._emit(node, parsed)
        elif section == "Protocol" and module == "KDF":
            if tail == "PBKDF2":
                self._emit(node, "PBKDF2")
            elif tail == "scrypt":
                self._emit(node, "SCRYPT")
            elif tail == "bcrypt":
                self._emit(node, "BCRYPT")

    def _scan_cipher_suite_string(self, node: ast.Call, value: str) -> None:
        """Suites and weak tokens in an OpenSSL cipher string (MEDIUM: string config)."""
        for token in re.split(r"[:,\s]+", value):
            for parsed in parse(token) if not token.startswith(("!", "-")) else []:
                if parsed.family == Family.PROTOCOL:
                    self._emit(node, parsed, confidence=Confidence.MEDIUM)
        upper = value.upper()
        for token, algorithm in _CIPHER_SUITE_TOKENS.items():
            if algorithm and token in upper and f"!{token}" not in upper:
                # "DES" is a cipher-suite algorithm name here, not a secret;
                # the guard avoids matching "DES" inside "3DES"/"DES-CBC3".
                if token == "DES" and ("3DES" in upper or "DES-CBC3" in upper):
                    continue
                self._emit(
                    node,
                    algorithm,
                    confidence=Confidence.MEDIUM,
                    note=f"cipher-suite string contains {token}",
                )
