"""Config & key-material detector: PEM/certs/keystores and TLS configuration.

Hard rules, tested explicitly:
- Private-key material is reported by *location and type only*. The key body
  is never decoded, stored, or echoed into any report.
- Certificates and public keys are public material; a minimal, defensive DER
  walk extracts only the algorithm OIDs. Anything that does not parse
  cleanly is reported as presence-only with algorithm UNKNOWN — never
  guessed.
- TLS config lines are matched against known directives (nginx, Apache,
  OpenSSL cnf); protocols below TLS 1.2 and weak cipher-suite tokens are
  flagged. Free-text mentions of "TLSv1" outside a directive are ignored.
"""

from __future__ import annotations

import base64
import binascii
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, replace
from pathlib import PurePath

from lattice.core.der import children as _children
from lattice.core.der import decode_oid as _decode_oid
from lattice.core.der import read_tlv as _read_tlv
from lattice.core.models import Confidence, CryptoAsset, Family
from lattice.detectors.base import Detector, make_snippet
from lattice.rules.algorithms import lookup

_KEY_EXTENSIONS = {".pem", ".key", ".crt", ".cer", ".csr", ".pub", ".p8"}
_BINARY_KEY_EXTENSIONS = {".p12", ".pfx", ".der", ".jks", ".keystore"}
#: files that often embed PEM text or base64-encoded PEM (Kubernetes secrets)
_EMBEDDING_EXTENSIONS = {".yaml", ".yml", ".json", ".env", ".tf", ".tfvars", ".properties"}
_KEY_FILE_NAME = re.compile(
    r"(?:^|[_.-])id_(?:rsa|dsa|ecdsa|ed25519)(?:_sk)?$|^(?:authorized_keys|known_hosts)2?$", re.I
)
_CONFIG_EXTENSIONS = {".conf", ".cnf", ".cfg", ".ini"}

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
    accepts_binary = True

    def applies_to(self, path: PurePath) -> bool:
        suffix = path.suffix.lower()
        if suffix in _KEY_EXTENSIONS | _BINARY_KEY_EXTENSIONS | _CONFIG_EXTENSIONS:
            return True
        if suffix in _EMBEDDING_EXTENSIONS:
            return True
        return _KEY_FILE_NAME.search(path.name) is not None

    def detect(self, path: PurePath, content: str) -> Iterable[CryptoAsset]:
        suffix = path.suffix.lower()
        if not content:
            if suffix in _BINARY_KEY_EXTENSIONS:
                yield CryptoAsset(
                    algorithm="UNKNOWN",
                    file_path=str(path),
                    line_number=1,
                    detector=self.name,
                    confidence=Confidence.HIGH,
                    snippet="",
                    usage_family=Family.KEY_MATERIAL,
                    material="keystore",
                    note=f"binary key/keystore file ({suffix}); contents not read",
                )
            return
        lines = content.splitlines()
        if "-----BEGIN " in content:
            yield from self._scan_pem_blocks(path, lines)
        if suffix in _EMBEDDING_EXTENSIONS:
            yield from self._scan_encoded_pem(path, lines)
            return
        yield from self._scan_ssh_keys(path, lines)
        yield from self._scan_tls_config(path, lines)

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
        further. A private key is reported from its label alone.
        """
        for number, line in enumerate(lines, start=1):
            for m in _ENCODED_PEM.finditer(line):
                head = _decode_b64(m.group()[:64])
                label = re.match(rb"-----BEGIN ([A-Z0-9 ]+)-----", head or b"")
                if not label:
                    continue
                if b"PRIVATE" in label.group(1):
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
                algorithm = _PRIVATE_KEY_LABELS[label] or "UNKNOWN"
                yield CryptoAsset(
                    algorithm=algorithm,
                    file_path=str(path),
                    line_number=start_line,
                    detector=self.name,
                    confidence=Confidence.HIGH,
                    snippet=f"-----BEGIN {label}----- [body not read]",
                    usage_family=None if _PRIVATE_KEY_LABELS[label] else Family.KEY_MATERIAL,
                    material="private-key",
                    note=(
                        "private-key material: location and type reported only; "
                        "key usage is unknown, scored conservatively"
                    ),
                )
            elif label in _CERTIFICATE_LABELS:
                yield from self._certificate_assets(path, start_line, body, label)
            elif label in ("DH PARAMETERS", "X9.42 DH PARAMETERS", "RSA PUBLIC KEY"):
                yield self._number_asset(path, start_line, body, label)
            elif label == "PUBLIC KEY":
                yield from self._public_key_assets(path, start_line, body)
            i = end
        return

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
    not_after = _der_date(validity[1][0], validity[1][1]) if len(validity) == 2 else None
    return _key_facts(fields[5][2], not_after)


def _key_facts(spki: bytes, not_after: str | None) -> CertificateFacts:
    oid = _spki_algorithm_oid(spki) or ""
    key_size, curve = _spki_parameters(spki)
    return CertificateFacts(
        _PUBLIC_KEY_OIDS.get(oid), key_size, curve, _PARAMETER_SETS.get(oid), not_after
    )
