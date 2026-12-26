"""Config & key-material detector: PEM/certs/keystores and TLS configuration.

Hard rules, tested explicitly:
- A private key is reported by location and by its public label: algorithm,
  curve, size. ``core.der.Peek`` stops decoding where the secret begins, and
  nothing but the label is kept or echoed.
- Certificates and public keys are public material; a minimal, defensive DER
  walk reads algorithm, size, curve and expiry. Anything that does not parse
  cleanly is reported as presence-only with algorithm UNKNOWN — never
  guessed.
- Encrypted keystores are never opened. The algorithms protecting them are
  named outside the encryption and are reported.
- TLS config lines are matched against known directives (nginx, Apache,
  OpenSSL cnf); protocols below TLS 1.2 and weak cipher-suite tokens are
  flagged. Free-text mentions of "TLSv1" outside a directive are ignored.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, replace
from pathlib import PurePath
from typing import Any

from pqsift.core.der import (
    KeyLabel,
    Peek,
    java_keystore_certificates,
    looks_like_certificate,
    openssh_label,
    private_key_label,
    walk_der,
)
from pqsift.core.der import children as _children
from pqsift.core.der import decode_oid as _decode_oid
from pqsift.core.der import read_tlv as _read_tlv
from pqsift.core.models import KEY_PROTECTION, Certificate, Confidence, CryptoAsset, Family
from pqsift.detectors.base import Detector, make_snippet
from pqsift.rules.algorithms import lookup
from pqsift.rules.names import canonical_curve, parse

_KEY_EXTENSIONS = {".pem", ".key", ".crt", ".cer", ".csr", ".pub", ".p8"}
_BINARY_KEY_EXTENSIONS = {
    ".p12", ".pfx", ".der", ".jks", ".jceks", ".keystore", ".truststore", ".ks", ".bcfks", ".p7b", ".p7c",
}  # fmt: skip
#: files that often embed PEM text or base64-encoded PEM (Kubernetes secrets)
_EMBEDDING_EXTENSIONS = {".yaml", ".yml", ".json", ".env", ".tf", ".tfvars", ".properties"}
_KEY_FILE_NAME = re.compile(
    r"(?:^|[_.-])id_(?:rsa|dsa|ecdsa|ed25519)(?:_sk)?$|^(?:authorized_keys|known_hosts)2?$", re.I
)
_CONFIG_EXTENSIONS = {".conf", ".cnf", ".cfg", ".ini"}
#: source code, where keys get pasted into string literals
_SOURCE_EXTENSIONS = {
    ".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".java", ".kt", ".scala", ".go", ".c", ".h",
    ".cc", ".cpp", ".hpp", ".cs", ".rs", ".rb", ".php", ".swift", ".sh", ".xml", ".toml", ".sql",
}  # fmt: skip
_JSON_KEY_EXTENSIONS = {".json", ".jwk", ".jwks"}

_PEM_BEGIN = re.compile(r"^-----BEGIN ([A-Z0-9 ]+)-----\s*$")

#: PEM label fragments -> (algorithm or None, material kind)
_PRIVATE_KEY_LABELS = {
    "RSA PRIVATE KEY": "RSA",
    "EC PRIVATE KEY": "ECDSA",
    "DSA PRIVATE KEY": "DSA",
    "OPENSSH PRIVATE KEY": None,
    "ENCRYPTED PRIVATE KEY": None,
    "PRIVATE KEY": None,  # PKCS#8: algorithm is inside the (never-read) body
}

#: signature-algorithm OID -> (signature algorithm, weak digest to co-report or None)
_SIGNATURE_OIDS: dict[str, tuple[str, str | None]] = {
    "1.2.840.113549.1.1.4": ("RSA", "MD5"),
    "1.2.840.113549.1.1.5": ("RSA", "SHA-1"),
    "1.2.840.113549.1.1.11": ("RSA", None),
    "1.2.840.113549.1.1.12": ("RSA", None),
    "1.2.840.113549.1.1.13": ("RSA", None),
    "1.2.840.113549.1.1.10": ("RSA", None),  # RSASSA-PSS
    "1.2.840.10045.4.1": ("ECDSA", "SHA-1"),
    "1.2.840.10045.4.3.2": ("ECDSA", None),
    "1.2.840.10045.4.3.3": ("ECDSA", None),
    "1.2.840.10045.4.3.4": ("ECDSA", None),
    "1.2.840.10040.4.3": ("DSA", "SHA-1"),
    "1.3.101.112": ("EDDSA", None),
    "1.3.101.113": ("EDDSA", None),
    "2.16.840.1.101.3.4.3.17": ("ML-DSA", None),
    "2.16.840.1.101.3.4.3.18": ("ML-DSA", None),
    "2.16.840.1.101.3.4.3.19": ("ML-DSA", None),
    **{f"2.16.840.1.101.3.4.3.{n}": ("SLH-DSA", None) for n in range(20, 32)},
    "1.2.840.113549.1.9.16.3.17": ("LMS", None),
    "1.3.6.1.5.5.7.6.34": ("XMSS", None),
    "1.3.6.1.5.5.7.6.35": ("XMSS", None),
    "0.4.0.127.0.15.1.1.13.0": ("XMSS", None),
    "0.4.0.127.0.15.1.1.14.0": ("XMSS", None),
}

_PARAMETER_SETS = {
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
    "2.16.840.1.101.3.4.4.1": "ML-KEM-512",
    "2.16.840.1.101.3.4.4.2": "ML-KEM-768",
    "2.16.840.1.101.3.4.4.3": "ML-KEM-1024",
}

_CURVE_OIDS = {
    "1.2.840.10045.3.1.1": "P-192",
    "1.3.132.0.33": "P-224",
    "1.2.840.10045.3.1.7": "P-256",
    "1.3.132.0.34": "P-384",
    "1.3.132.0.35": "P-521",
    "1.3.132.0.10": "secp256k1",
}

#: SubjectPublicKeyInfo algorithm OID -> algorithm
_PUBLIC_KEY_OIDS = {
    "1.2.840.113549.1.1.1": "RSA",
    "1.2.840.10045.2.1": "ECDSA",
    "1.2.840.10040.4.1": "DSA",
    "1.3.101.110": "ECDH",  # X25519
    "1.3.101.111": "ECDH",  # X448
    "1.3.101.112": "EDDSA",
    "1.3.101.113": "EDDSA",
    **{oid: name[:6] for oid, name in _PARAMETER_SETS.items()},
    **{f"2.16.840.1.101.3.4.3.{n}": "SLH-DSA" for n in range(20, 32)},
    "1.2.840.113549.1.9.16.3.17": "LMS",
    "1.3.6.1.5.5.7.6.34": "XMSS",
    "1.3.6.1.5.5.7.6.35": "XMSS",
    "0.4.0.127.0.15.1.1.13.0": "XMSS",  # identifiers used before RFC 9802
    "0.4.0.127.0.15.1.1.14.0": "XMSS",
}

_CURVES_25519 = {
    "1.3.101.110": "X25519",
    "1.3.101.111": "X448",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
}

#: a whole PEM block inside a string literal, possibly split over several
_PASTED_PEM = re.compile(
    r"-----BEGIN (?P<label>[A-Z0-9 ]{5,40})-----(?P<body>(?:(?!-----).){60,20000})-----END (?P=label)-----",
    re.DOTALL,
)
_LITERAL_JOIN = re.compile(r"(?<!\\)\\+[nr]|[\"'`]\s*+[+.,&_\\]?\s*+(?:vbCrLf)?\s*+[\"'`]|\s+")

#: algorithms named outside the encrypted part of a keystore or key
_PROTECTION_OIDS: dict[str, tuple[str, int | None, str | None, Family | None, str | None]] = {
    "1.2.840.113549.1.5.12": ("PBKDF2", None, None, Family.KDF, None),
    "1.3.6.1.4.1.11591.4.11": ("SCRYPT", None, None, Family.KDF, None),
    "2.16.840.1.101.3.4.1.2": ("AES-128", 128, "CBC", None, None),
    "2.16.840.1.101.3.4.1.22": ("AES-192", 192, "CBC", None, None),
    "2.16.840.1.101.3.4.1.42": ("AES-256", 256, "CBC", None, None),
    "2.16.840.1.101.3.4.1.6": ("AES-128", 128, "GCM", None, None),
    "2.16.840.1.101.3.4.1.46": ("AES-256", 256, "GCM", None, None),
    "1.2.840.113549.3.7": ("3DES", None, "CBC", None, None),
    "1.3.14.3.2.7": ("DES", None, "CBC", None, None),
    "1.2.840.113549.3.2": ("RC2", None, "CBC", None, None),
    "1.2.840.113549.1.12.1.1": ("RC4", 128, None, None, None),
    "1.2.840.113549.1.12.1.2": ("RC4", 40, None, None, None),
    "1.2.840.113549.1.12.1.3": ("3DES", None, "CBC", None, None),
    "1.2.840.113549.1.12.1.4": ("3DES", None, "CBC", None, None),
    "1.2.840.113549.1.12.1.5": ("RC2", 128, "CBC", None, None),
    "1.2.840.113549.1.12.1.6": ("RC2", 40, "CBC", None, None),
    "1.2.840.113549.1.5.3": ("DES", None, "CBC", None, None),
    "1.2.840.113549.1.5.10": ("DES", None, "CBC", None, None),
}
_PRF_OIDS = {
    "1.2.840.113549.2.7": "SHA-1",
    "1.2.840.113549.2.9": "SHA-256",
    "1.2.840.113549.2.10": "SHA-384",
    "1.2.840.113549.2.11": "SHA-512",
}
_MAC_DIGEST_OIDS = {
    "1.2.840.113549.2.5": "MD5",
    "1.3.14.3.2.26": "SHA-1",
    "2.16.840.1.101.3.4.2.1": "SHA-256",
    "2.16.840.1.101.3.4.2.2": "SHA-384",
    "2.16.840.1.101.3.4.2.3": "SHA-512",
}

#: base64 of "-----BEGIN ", the start of PEM text stored as a secret value
_ENCODED_PEM = re.compile(r"LS0tLS1CRUdJTi[A-Za-z0-9+/]+={0,2}")

_NGINX_PROTOCOLS = re.compile(r"^\s*ssl_protocols\s+([^;#]+)", re.IGNORECASE)
_NGINX_CIPHERS = re.compile(r"^\s*ssl_ciphers\s+['\"]?([^;#'\"]+)", re.IGNORECASE)
_APACHE_PROTOCOL = re.compile(r"^\s*SSLProtocol\s+(.+)$", re.IGNORECASE)
_APACHE_CIPHERS = re.compile(r"^\s*SSLCipherSuite\s+['\"]?([^#'\"]+)", re.IGNORECASE)
_OPENSSL_MINPROTO = re.compile(r"^\s*MinProtocol\s*=\s*(\S+)", re.IGNORECASE)
_OPENSSL_CIPHERSTRING = re.compile(r"^\s*CipherString\s*=\s*(\S+)", re.IGNORECASE)

_WEAK_SUITE_TOKENS = {
    "RC4": "RC4",
    "3DES": "3DES",
    "DES-CBC3": "3DES",
    "DES": "DES",
    "MD5": "MD5",
}


_CERTIFICATE_LABELS = {
    "CERTIFICATE": "certificate",
    "X509 CERTIFICATE": "certificate",
    "TRUSTED CERTIFICATE": "certificate",
    "CERTIFICATE REQUEST": "certificate-request",
    "NEW CERTIFICATE REQUEST": "certificate-request",
}


class ConfigDetector(Detector):
    """Detector for certificates, key files, keystores, and TLS configuration."""

    name = "config"

    def applies_to(self, path: PurePath) -> bool:
        suffix = path.suffix.lower()
        if suffix in _KEY_EXTENSIONS | _BINARY_KEY_EXTENSIONS | _CONFIG_EXTENSIONS:
            return True
        if suffix in _EMBEDDING_EXTENSIONS | _SOURCE_EXTENSIONS | _JSON_KEY_EXTENSIONS:
            return True
        return _KEY_FILE_NAME.search(path.name) is not None

    def detect(self, path: PurePath, content: str) -> Iterable[CryptoAsset]:
        suffix = path.suffix.lower()
        lines = content.splitlines()
        if suffix in _SOURCE_EXTENSIONS:
            if "-----BEGIN " in content:
                yield from self._scan_pasted_pem(path, content)
            return
        if "-----BEGIN " in content:
            found = list(self._scan_pem_blocks(path, lines))
            yield from found or self._scan_pasted_pem(path, content)
        if suffix in _JSON_KEY_EXTENSIONS and '"kty"' in content:
            yield from self._scan_json_keys(path, content, lines)
        if suffix in _EMBEDDING_EXTENSIONS:
            yield from self._scan_encoded_pem(path, lines)
            return
        yield from self._scan_ssh_keys(path, lines)
        yield from self._scan_tls_config(path, lines)

    def detect_binary(self, path: PurePath, raw: bytes) -> Iterable[CryptoAsset]:
        """Keystores and DER keys: public certificates, labels, protecting algorithms."""
        suffix = path.suffix.lower()
        if suffix not in _BINARY_KEY_EXTENSIONS | _KEY_EXTENSIONS and raw[:4] not in (
            b"\xfe\xed\xfe\xed",
            b"\xce\xce\xce\xce",
        ):
            return
        certificates = java_keystore_certificates(raw)
        label = None if certificates else private_key_label(Peek(raw))
        if label is not None:
            yield from self._private_key(path, 1, f"DER private key ({suffix})", label)
            return
        if _spki_algorithm_oid(raw) in _PUBLIC_KEY_OIDS:
            encoded = base64.b64encode(raw).decode("ascii")
            yield from self._public_key_assets(path, 1, encoded)
            return
        yield CryptoAsset(
            algorithm="UNKNOWN",
            file_path=str(path),
            line_number=1,
            detector=self.name,
            confidence=Confidence.HIGH,
            usage_family=Family.KEY_MATERIAL,
            material="keystore",
            note=f"binary key/keystore file ({suffix}); encrypted contents not opened",
        )
        if raw[:1] == b"\x30":
            elements = list(walk_der(raw))
            certificates = [whole for tag, _, whole in elements if tag == 0x30][:4000]
            certificates = [whole for whole in certificates if looks_like_certificate(whole)]
            oids = [_decode_oid(value) or "" for tag, value, _ in elements if tag == 0x06]
            yield from self._protection(path, 1, oids, suffix in (".p12", ".pfx"))
        for certificate in certificates:
            encoded = base64.b64encode(certificate).decode("ascii")
            for asset in self._certificate_assets(path, 1, encoded, "CERTIFICATE"):
                yield replace(asset, snippet="", note=f"in keystore; {asset.note}")

    # -- keys outside key files ---------------------------------------------------

    def _scan_pasted_pem(self, path: PurePath, content: str) -> Iterator[CryptoAsset]:
        """Keys and certificates pasted into string literals, where they really decode."""
        for m in _PASTED_PEM.finditer(content):
            label = m.group("label")
            body = _LITERAL_JOIN.sub("", m.group("body")).strip("\"'`+.,\\")
            if label in _PRIVATE_KEY_LABELS:
                if not self._readable_label(label, body):
                    continue
            elif not (_decode_b64(body) or b"").startswith(b"\x30"):
                continue
            line = content.count("\n", 0, m.start()) + 1
            for asset in self._scan_pem_blocks(
                path, [f"-----BEGIN {label}-----", body, f"-----END {label}-----"]
            ):
                yield replace(asset, line_number=line, note=f"embedded in source; {asset.note}")

    @staticmethod
    def _readable_label(label: str, body: str) -> bool:
        data = Peek(body)
        if label == "OPENSSH PRIVATE KEY":
            return openssh_label(data) is not None
        return private_key_label(data) is not None

    def _scan_json_keys(
        self, path: PurePath, content: str, lines: list[str]
    ) -> Iterator[CryptoAsset]:
        """JSON Web Keys: type, curve and modulus length; private members are ignored."""
        try:
            document = json.loads(content)
        except (ValueError, RecursionError):
            return
        keys: list[dict[str, Any]] = []
        pending: list[Any] = [document]
        while pending and len(keys) < 1000:
            item = pending.pop()
            if isinstance(item, dict):
                if isinstance(item.get("kty"), str):
                    keys.append(item)
                else:
                    pending.extend(reversed(list(item.values())))
            elif isinstance(item, list):
                pending.extend(reversed(item))
        places = [i for i, line in enumerate(lines, start=1) for _ in re.findall('"kty"', line)]
        for key, line in zip(keys, places, strict=False):
            yield from self._json_key(path, line, key)

    def _json_key(self, path: PurePath, line: int, key: dict[str, Any]) -> Iterator[CryptoAsset]:
        kind, curve = key["kty"], str(key.get("crv", ""))
        named = parse(str(key.get("alg", "")))
        size, algorithm = None, None
        family = Family.SIGNATURE if key.get("use") == "sig" else None
        if kind == "RSA":
            algorithm = "RSA"
            modulus = key.get("n")
            size = len(modulus.rstrip("=")) * 6 // 64 * 64 if isinstance(modulus, str) else None
            family = family or (named[0].family if named else None)
        elif kind == "EC":
            exchange = key.get("use") == "enc" or str(key.get("alg", "")).startswith("ECDH")
            algorithm = "ECDH" if exchange else "ECDSA"
            family = Family.KEY_EXCHANGE if exchange else Family.SIGNATURE
        elif kind == "OKP":
            algorithm = "ECDH" if curve.startswith("X") else "EDDSA"
            family = None
        elif named:
            algorithm, size, family = named[0].algorithm, named[0].key_size, named[0].family
        if algorithm is None:
            return
        yield CryptoAsset(
            algorithm=algorithm,
            file_path=str(path),
            line_number=line,
            detector=self.name,
            confidence=Confidence.HIGH,
            snippet=f'"kty": "{kind}" [key material not shown]',
            key_size=size or None,
            curve=canonical_curve(curve) or (curve if kind == "OKP" else None),
            usage_family=family,
            parameter_set=named[0].parameter_set if named else None,
            material="private-key" if "d" in key or "k" in key else "public-key",
            note="JSON Web Key",
        )

    def _private_key(
        self, path: PurePath, line: int, snippet: str, label: KeyLabel
    ) -> Iterator[CryptoAsset]:
        """A private key described by its public label, or by what protects it."""
        oid = label.oid or ""
        algorithm = _PUBLIC_KEY_OIDS.get(oid)
        base = CryptoAsset(
            algorithm=algorithm or "UNKNOWN",
            file_path=str(path),
            line_number=line,
            detector=self.name,
            confidence=Confidence.HIGH,
            snippet=f"{snippet} [key not read]",
            key_size=label.modulus_bits,
            curve=_CURVE_OIDS.get(label.parameter_oid or "") or _CURVES_25519.get(oid),
            parameter_set=_PARAMETER_SETS.get(oid),
            usage_family=None if algorithm else Family.KEY_MATERIAL,
            material="private-key",
            note="private key: only its public label was read; scored conservatively",
        )
        yield base
        if label.protection:
            elements = walk_der(b"\x30" + _length(len(label.protection)) + label.protection)
            oids = [_decode_oid(value) or "" for tag, value, _ in elements if tag == 0x06]
            yield from self._protection(path, line, oids, keystore=False)

    def _protection(
        self, path: PurePath, line: int, oids: list[str], keystore: bool
    ) -> Iterator[CryptoAsset]:
        """Algorithms that protect a key or keystore, from identifiers outside it."""
        what = "keystore" if keystore else "private key"
        prf = next((_PRF_OIDS[oid] for oid in oids if oid in _PRF_OIDS), None)
        base = CryptoAsset("", str(path), line, self.name, Confidence.HIGH, material=KEY_PROTECTION)
        for oid in dict.fromkeys(oids):
            known = _PROTECTION_OIDS.get(oid)
            if known is None:
                continue
            algorithm, size, mode, family, _ = known
            yield replace(
                base,
                algorithm=algorithm,
                key_size=size,
                mode=mode,
                usage_family=family,
                digest=(prf or "SHA-1") if algorithm == "PBKDF2" else None,
                note=f"protects the {what}",
            )
        digests = [_MAC_DIGEST_OIDS[oid] for oid in oids if oid in _MAC_DIGEST_OIDS]
        if keystore and digests:
            yield replace(
                base,
                algorithm="HMAC",
                usage_family=Family.MAC,
                digest=digests[-1],
                note="integrity check of the keystore",
            )

    # -- SSH public keys ----------------------------------------------------------

    _SSH_KEY = re.compile(
        r"(?:^|\s)(?P<type>ssh-rsa|ssh-dss|(?:sk-)?ssh-ed25519(?:@openssh\.com)?"
        r"|(?:sk-)?ecdsa-sha2-nistp(?:256|384|521)(?:@openssh\.com)?)\s+(?P<blob>AAAA[\w+/=]+)"
    )

    def _scan_ssh_keys(self, path: PurePath, lines: list[str]) -> Iterator[CryptoAsset]:
        for i, line_text in enumerate(lines, start=1):
            m = self._SSH_KEY.search(line_text) if "AAAA" in line_text else None
            if not m:
                continue
            key_type = m.group("type")
            curve = re.search(r"nistp(\d+)", key_type)
            algorithm = (
                "RSA"
                if "rsa" in key_type
                else "DSA"
                if "dss" in key_type
                else "ECDSA"
                if curve
                else "EDDSA"
            )
            yield CryptoAsset(
                algorithm=algorithm,
                file_path=str(path),
                line_number=i,
                detector=self.name,
                confidence=Confidence.HIGH,
                snippet=f"{key_type} [key material not shown]",
                key_size=_ssh_rsa_bits(m.group("blob")) if algorithm == "RSA" else None,
                curve=f"P-{curve.group(1)}"
                if curve
                else "Ed25519"
                if algorithm == "EDDSA"
                else None,
                usage_family=Family.SIGNATURE,
                material="public-key",
                note="SSH public key (host/user authentication is signature usage)",
            )

    def _scan_encoded_pem(self, path: PurePath, lines: list[str]) -> Iterator[CryptoAsset]:
        """PEM text stored base64-encoded, as in a Kubernetes TLS secret.

        The label is decoded first; only certificates and public keys are read
        further. Of a private key, just enough is decoded to read its label.
        """
        for number, line in enumerate(lines, start=1):
            for m in _ENCODED_PEM.finditer(line):
                head = _decode_b64(m.group()[:64])
                label = re.match(rb"-----BEGIN ([A-Z0-9 ]+)-----", head or b"")
                if not label:
                    continue
                name = label.group(1).decode("ascii")
                if "PRIVATE" in name:
                    peek = Peek.encoded_pem(m.group(), len(label.group()))
                    found = private_key_label(peek) if name != "OPENSSH PRIVATE KEY" else None
                    if found:
                        snippet = f"-----BEGIN {name}-----"
                        yield from self._private_key(path, number, snippet, found)
                        continue
                    text = [label.group().decode("ascii")]
                else:
                    text = (_decode_b64(m.group()) or b"").decode("ascii", "replace").splitlines()
                for asset in self._scan_pem_blocks(path, text):
                    yield replace(asset, line_number=number)

    # -- PEM material -----------------------------------------------------------

    def _scan_pem_blocks(self, path: PurePath, lines: list[str]) -> Iterator[CryptoAsset]:
        i = 0
        while i < len(lines):
            m = _PEM_BEGIN.match(lines[i].strip())
            if not m:
                i += 1
                continue
            label = m.group(1)
            start_line = i + 1  # 1-based
            body, end = self._pem_body(lines, i + 1, label)
            if label in _PRIVATE_KEY_LABELS:
                yield from self._private_pem(path, start_line, body, label)
            elif label in _CERTIFICATE_LABELS:
                yield from self._certificate_assets(path, start_line, body, label)
            elif label in ("DH PARAMETERS", "X9.42 DH PARAMETERS", "RSA PUBLIC KEY"):
                yield self._number_asset(path, start_line, body, label)
            elif label == "PUBLIC KEY":
                yield from self._public_key_assets(path, start_line, body)
            i = end
        return

    def _private_pem(
        self, path: PurePath, line: int, body: str, label: str
    ) -> Iterator[CryptoAsset]:
        snippet = f"-----BEGIN {label}-----"
        encrypted = _DEK_INFO.search(body)
        if label == "OPENSSH PRIVATE KEY":
            ssh = openssh_label(Peek(body))
            if ssh:
                yield from self._openssh_key(path, line, snippet, ssh)
                return
        elif encrypted is None:
            found = private_key_label(Peek(body))
            if found:
                yield from self._private_key(path, line, snippet, found)
                return
        algorithm = _PRIVATE_KEY_LABELS[label]
        asset = CryptoAsset(
            algorithm=algorithm or "UNKNOWN",
            file_path=str(path),
            line_number=line,
            detector=self.name,
            confidence=Confidence.HIGH,
            snippet=f"{snippet} [key not read]",
            usage_family=None if algorithm else Family.KEY_MATERIAL,
            material="private-key",
            note="private key: location and type only; scored conservatively",
        )
        yield asset
        for parsed in parse(encrypted.group(1)) if encrypted else []:
            yield replace(
                asset,
                algorithm=parsed.algorithm,
                key_size=parsed.key_size,
                mode=parsed.mode,
                usage_family=parsed.family,
                material=KEY_PROTECTION,
                note="protects the private key",
            )

    def _openssh_key(
        self, path: PurePath, line: int, snippet: str, ssh: tuple[str, str, bytes]
    ) -> Iterator[CryptoAsset]:
        cipher, derivation, public = ssh
        length = int.from_bytes(public[:4], "big")
        kind = public[4 : 4 + length].decode("ascii", "replace")
        text = f"{kind} {base64.b64encode(public).decode('ascii')}"
        for asset in self._scan_ssh_keys(path, [text]):
            yield replace(
                asset,
                line_number=line,
                snippet=f"{snippet} [key not read]",
                material="private-key",
                note="OpenSSH private key: only its public half was read",
            )
        if cipher != "none":
            for name in (cipher, derivation):
                for parsed in parse(name):
                    yield CryptoAsset(
                        algorithm=parsed.algorithm,
                        file_path=str(path),
                        line_number=line,
                        detector=self.name,
                        confidence=Confidence.HIGH,
                        snippet=f"{snippet} [key not read]",
                        key_size=parsed.key_size,
                        mode=parsed.mode,
                        usage_family=parsed.family,
                        material=KEY_PROTECTION,
                        note="protects the private key",
                    )

    @staticmethod
    def _pem_body(lines: list[str], start: int, label: str) -> tuple[str, int]:
        """Collect the base64 body until the matching END line (or EOF)."""
        body: list[str] = []
        i = start
        while i < len(lines):
            if lines[i].strip() == f"-----END {label}-----":
                return "".join(body), i + 1
            body.append(lines[i].strip())
            i += 1
        return "".join(body), i

    def _certificate_assets(
        self, path: PurePath, line: int, body: str, label: str
    ) -> Iterator[CryptoAsset]:
        material = _CERTIFICATE_LABELS[label]
        der = _decode_b64(body)
        oid = _certificate_signature_oid(der)
        mapped = _SIGNATURE_OIDS.get(oid or "")
        facts = certificate_facts(der, request=material != "certificate")
        base = CryptoAsset(
            algorithm="UNKNOWN",
            file_path=str(path),
            line_number=line,
            detector=self.name,
            confidence=Confidence.HIGH,
            snippet=f"-----BEGIN {label}-----",
            usage_family=Family.SIGNATURE,
            material=material,
            not_after=facts.not_after,
            certificate=None
            if material != "certificate"
            else Certificate(facts.subject, facts.issuer, facts.not_before, oid, facts.key_text),
        )
        if der and der[0] != 0x30:
            return  # decodes cleanly to something that is not a certificate at all
        if mapped is None and facts.key_algorithm is None:
            yield replace(
                base,
                confidence=Confidence.LOW,
                usage_family=Family.KEY_MATERIAL,
                note=f"{material} did not parse cleanly; presence reported only",
            )
            return
        algorithm, weak_digest = mapped or (None, None)
        # A key of another type than the signature (an ECDSA key signed by an RSA
        # CA) is its own finding; a key of the same type lends its size.
        same_key = facts.key_algorithm == algorithm
        if facts.key_algorithm and not same_key:
            yield replace(
                base,
                algorithm=facts.key_algorithm,
                key_size=facts.key_size,
                curve=facts.curve,
                parameter_set=facts.parameter_set,
                note=f"public key held by the {material}",
            )
        if algorithm is None:
            return
        yield replace(
            base,
            algorithm=algorithm,
            key_size=facts.key_size if same_key else None,
            curve=facts.curve if same_key else None,
            parameter_set=_PARAMETER_SETS.get(oid or ""),
            note=f"{material} signature algorithm (OID {oid})"
            + (f"; expires {facts.not_after}" if facts.not_after else ""),
        )
        if weak_digest:
            yield replace(
                base,
                algorithm=weak_digest,
                usage_family=Family.HASH,
                note=f"weak digest in {material} signature (OID {oid})",
            )

    def _number_asset(self, path: PurePath, line: int, body: str, label: str) -> CryptoAsset:
        """DH parameters and PKCS#1 public keys: SEQ whose first INTEGER is the modulus."""
        outer = _children(_decode_b64(body) or b"")
        numbers = _children(outer[0][1]) if outer else []
        bits = int.from_bytes(numbers[0][1], "big").bit_length() if numbers else 0
        dh = "DH" in label
        return CryptoAsset(
            algorithm="DH" if dh else "RSA",
            file_path=str(path),
            line_number=line,
            detector=self.name,
            confidence=Confidence.HIGH,
            snippet=f"-----BEGIN {label}-----",
            key_size=bits or None,
            usage_family=Family.KEY_EXCHANGE if dh else None,
            material="parameters" if dh else "public-key",
            note="Diffie-Hellman group used for key exchange" if dh else "PKCS#1 public key",
        )

    def _public_key_assets(self, path: PurePath, line: int, body: str) -> Iterator[CryptoAsset]:
        der = _decode_b64(body)
        oid = _spki_algorithm_oid(der)
        algorithm = _PUBLIC_KEY_OIDS.get(oid or "")
        key_size, curve = _spki_parameters(der) if algorithm else (None, None)
        yield CryptoAsset(
            algorithm=algorithm or "UNKNOWN",
            file_path=str(path),
            line_number=line,
            detector=self.name,
            confidence=Confidence.HIGH if algorithm else Confidence.LOW,
            snippet="-----BEGIN PUBLIC KEY-----",
            key_size=key_size,
            curve=curve,
            parameter_set=_PARAMETER_SETS.get(oid or ""),
            usage_family=None if algorithm else Family.KEY_MATERIAL,
            material="public-key",
            note=(
                f"public key algorithm (OID {oid})"
                if algorithm
                else f"public key of an unrecognized type (OID {oid})"
                if oid
                else "public key did not parse cleanly; presence reported only"
            ),
        )

    # -- TLS configuration --------------------------------------------------------

    def _scan_tls_config(self, path: PurePath, lines: list[str]) -> Iterator[CryptoAsset]:
        for i, line_text in enumerate(lines, start=1):
            protocols: list[str] = []
            for pattern in (_NGINX_PROTOCOLS, _APACHE_PROTOCOL, _OPENSSL_MINPROTO):
                m = pattern.match(line_text)
                if m:
                    for token in m.group(1).split():
                        if token.startswith(("-", "!")):
                            continue  # Apache exclusion syntax: protocol disabled
                        token = token.removeprefix("+")  # "+TLSv1" enables it
                        if token.lower() == "all":
                            continue
                        protocols.append(token)
            for token in protocols:
                info = lookup(token)
                if info is not None and info.family == Family.PROTOCOL:
                    yield CryptoAsset(
                        algorithm=info.name,
                        file_path=str(path),
                        line_number=i,
                        detector=self.name,
                        confidence=Confidence.MEDIUM,
                        snippet=make_snippet(lines, i),
                        usage_family=Family.PROTOCOL,
                        note="TLS protocol version enabled in configuration",
                    )
            for pattern in (_NGINX_CIPHERS, _APACHE_CIPHERS, _OPENSSL_CIPHERSTRING):
                m = pattern.match(line_text)
                if not m:
                    continue
                suite = m.group(1).upper()
                for token, algorithm in _WEAK_SUITE_TOKENS.items():
                    if token in suite and f"!{token}" not in suite:
                        # "DES" is a cipher-suite algorithm name here, not a secret.
                        if token == "DES" and ("3DES" in suite or "DES-CBC3" in suite):
                            continue
                        yield CryptoAsset(
                            algorithm=algorithm,
                            file_path=str(path),
                            line_number=i,
                            detector=self.name,
                            confidence=Confidence.MEDIUM,
                            snippet=make_snippet(lines, i),
                            note=f"cipher-suite configuration contains {token}",
                        )


# -- minimal defensive DER walking (certificates/public keys are public data) --


#: ``DEK-Info: AES-256-CBC,<iv>`` in front of a traditionally encrypted key
_DEK_INFO = re.compile(r"DEK-Info:\s*([A-Z0-9-]+)")


def _length(size: int) -> bytes:
    if size < 0x80:
        return bytes([size])
    encoded = size.to_bytes((size.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(encoded)]) + encoded


def _decode_b64(body: str) -> bytes | None:
    try:
        return base64.b64decode(body, validate=True)
    except (binascii.Error, ValueError):
        return None


def _certificate_signature_oid(der: bytes | None) -> str | None:
    """Extract signatureAlgorithm OID from Certificate ::= SEQ{tbs, sigAlg, sig}."""
    if not der:
        return None
    outer = _read_tlv(der, 0)
    if outer is None or outer[0] != 0x30:
        return None
    body = outer[1]
    tbs = _read_tlv(body, 0)
    if tbs is None:
        return None
    sig_alg = _read_tlv(body, tbs[2])
    if sig_alg is None or sig_alg[0] != 0x30:
        return None
    oid_tlv = _read_tlv(sig_alg[1], 0)
    if oid_tlv is None or oid_tlv[0] != 0x06:
        return None
    return _decode_oid(oid_tlv[1])


def _spki_algorithm_oid(der: bytes | None) -> str | None:
    """Extract algorithm OID from SubjectPublicKeyInfo ::= SEQ{SEQ{OID,...}, BITSTRING}."""
    if not der:
        return None
    outer = _read_tlv(der, 0)
    if outer is None or outer[0] != 0x30:
        return None
    alg_seq = _read_tlv(outer[1], 0)
    if alg_seq is None or alg_seq[0] != 0x30:
        return None
    oid_tlv = _read_tlv(alg_seq[1], 0)
    if oid_tlv is None or oid_tlv[0] != 0x06:
        return None
    return _decode_oid(oid_tlv[1])


@dataclass(frozen=True)
class CertificateFacts:
    """Public facts read from a certificate body; every field may be unknown."""

    key_algorithm: str | None = None
    key_size: int | None = None
    curve: str | None = None
    parameter_set: str | None = None
    not_after: str | None = None
    not_before: str | None = None
    subject: str | None = None
    issuer: str | None = None

    @property
    def key_text(self) -> str | None:
        """``RSA 2048``, ``ECDSA P-256``."""
        detail = self.parameter_set or self.curve or self.key_size
        return f"{self.key_algorithm} {detail or ''}".strip() if self.key_algorithm else None


def _spki_parameters(der: bytes | None) -> tuple[int | None, str | None]:
    """(RSA modulus bits, named curve) from a SubjectPublicKeyInfo."""
    outer = _children(der or b"")
    parts = _children(outer[0][1]) if outer else []
    if len(parts) != 2 or parts[0][0] != 0x30:
        return None, None
    algorithm = _children(parts[0][1])
    oid = _decode_oid(algorithm[0][1]) if algorithm and algorithm[0][0] == 0x06 else None
    if oid == "1.2.840.10045.2.1" and len(algorithm) > 1:
        return None, _CURVE_OIDS.get(_decode_oid(algorithm[1][1]) or "")
    if oid == "1.2.840.113549.1.1.1" and parts[1][1][:1] == b"\x00":
        key = _children(parts[1][1][1:])
        numbers = _children(key[0][1]) if key else []
        if numbers and numbers[0][0] == 0x02:
            return int.from_bytes(numbers[0][1], "big").bit_length(), None
    return None, _CURVES_25519.get(oid or "")


def _der_date(tag: int, value: bytes) -> str | None:
    """ISO date from a UTCTime or GeneralizedTime."""
    text = value.decode("ascii", errors="replace")
    if tag == 0x17 and re.match(r"^\d{10,12}Z$", text):
        century = "19" if int(text[:2]) >= 50 else "20"
        text = century + text
    elif tag != 0x18 or not re.match(r"^\d{12,14}", text):
        return None
    return f"{text[:4]}-{text[4:6]}-{text[6:8]}"


def _ssh_rsa_bits(blob: str) -> int | None:
    """Modulus size from an ``ssh-rsa`` public key: three length-prefixed fields."""
    data = _decode_b64(blob) or b""
    offset, value = 0, b""
    for _ in range(3):
        length = int.from_bytes(data[offset : offset + 4], "big")
        value = data[offset + 4 : offset + 4 + length]
        offset += 4 + length
    return int.from_bytes(value, "big").bit_length() or None


def certificate_facts(der: bytes | None, request: bool = False) -> CertificateFacts:
    """Subject key and expiry of a certificate (or request). Bad input gives blanks."""
    outer = _children(der or b"")
    body = _children(outer[0][1]) if outer and outer[0][0] == 0x30 else []
    fields = _children(body[0][1]) if body else []
    if request:  # version, subject, subjectPublicKeyInfo
        return _key_facts(fields[2][2], None) if len(fields) > 2 else CertificateFacts()
    if fields and fields[0][0] == 0xA0:
        fields = fields[1:]  # explicit version
    # serial, signature, issuer, validity, subject, subjectPublicKeyInfo
    if len(fields) < 6:
        return CertificateFacts()
    validity = _children(fields[3][1])
    dates = [_der_date(tag, value) for tag, value, _ in validity] if len(validity) == 2 else []
    not_before, not_after = dates or (None, None)
    return replace(
        _key_facts(fields[5][2], not_after),
        not_before=not_before,
        subject=_distinguished_name(fields[4][1]),
        issuer=_distinguished_name(fields[2][1]),
    )


#: attribute types of a distinguished name (RFC 4514)
_NAME_PARTS = {
    "2.5.4.3": "CN",
    "2.5.4.5": "serialNumber",
    "2.5.4.6": "C",
    "2.5.4.7": "L",
    "2.5.4.8": "ST",
    "2.5.4.10": "O",
    "2.5.4.11": "OU",
    "0.9.2342.19200300.100.1.25": "DC",
    "1.2.840.113549.1.9.1": "emailAddress",
}


def _distinguished_name(value: bytes) -> str | None:
    """A Name as text: ``CN=example.org, O=Example``."""
    parts = []
    for _, group, _ in _children(value)[:40]:
        for _, pair, _ in _children(group):
            fields = _children(pair)
            if len(fields) != 2 or fields[0][0] != 0x06:
                continue
            kind = _decode_oid(fields[0][1]) or "?"
            encoding = "utf-16-be" if fields[1][0] == 0x1E else "utf-8"
            text = fields[1][1][:200].decode(encoding, "replace")
            shown = "".join(c if c.isprintable() else "?" for c in text)
            shown = re.sub(r"([,+\\])", r"\\\1", shown)
            parts.append(f"{_NAME_PARTS.get(kind, kind)}={shown}")
    return ", ".join(parts) or None


def _key_facts(spki: bytes, not_after: str | None) -> CertificateFacts:
    oid = _spki_algorithm_oid(spki) or ""
    key_size, curve = _spki_parameters(spki)
    return CertificateFacts(
        _PUBLIC_KEY_OIDS.get(oid), key_size, curve, _PARAMETER_SETS.get(oid), not_after
    )
