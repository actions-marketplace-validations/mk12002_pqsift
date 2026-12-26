"""The CERT-In profile: which of the minimum CBOM elements a scan could fill.

CERT-In, the Indian Computer Emergency Response Team, lists 30 minimum elements for a CBOM in
its *Technical Guidelines on SBOM, QBOM & CBOM, AIBOM and HBOM*, version 2.0 (9 July 2025),
Table 9: eight for an algorithm, seven for a key, five for a protocol, ten for a certificate.

A source scan can fill some of them. Nothing in a file shows when a key was activated, so
such an element is reported as missing, with who can supply it, and never guessed.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import PurePosixPath

from pqsift.core.facts import SIGNATURE_NAMES, classical_bits, functions, object_identifier
from pqsift.core.models import CBOM, CryptoAsset, Family, Finding, KeyRecord
from pqsift.core.text import md_cell

GUIDELINE = (
    "CERT-In, Technical Guidelines on SBOM, QBOM & CBOM, AIBOM and HBOM, version 2.0 "
    "(9 July 2025), Table 9"
)
ELEMENTS: dict[str, tuple[str, ...]] = {
    "Algorithms": (
        "Name", "Asset Type", "Primitive", "Mode", "Crypto Functions",
        "Classical security level", "OID", "List",
    ),
    "Keys": ("Name", "Asset Type", "id", "state", "size", "Creation Date", "Activation Date"),
    "Protocols": ("Name", "Asset Type", "Version", "Cipher Suites", "OID"),
    "Certificates": (
        "Name", "Asset Type", "Subject Name", "Issuer Name", "Not Valid Before",
        "Not Valid After", "Signature Algorithm Reference", "Subject Public Key Reference",
        "Certificate Format", "Certificate Extension",
    ),
}  # fmt: skip

#: Value of an element that does not exist for this asset, such as the mode of a hash.
NOT_APPLICABLE = "n/a"

_HOW_TO_FILL = {
    ("Algorithms", "Primitive"): "pqsift does not know this algorithm. Look it up.",
    ("Algorithms", "Mode"): "The call does not show the mode. Read the code around it.",
    ("Algorithms", "Crypto Functions"): "pqsift does not know this algorithm. Look it up.",
    ("Algorithms", "Classical security level"): "The key size or curve is not visible in the "
    "code, or the algorithm is broken. Find the size where the key is made.",
    ("Algorithms", "OID"): "The OID depends on the size, mode or digest, and the call does not "
    "show it.",
    ("Keys", "size"): "The file does not show it, for example because the key is encrypted.",
    ("Keys", "state"): "Only the owner of the key knows. Add a `[[key]]` entry to pqsift.toml.",
    ("Keys", "Creation Date"): "Only the owner of the key knows. Add a `[[key]]` entry to "
    "pqsift.toml.",
    ("Keys", "Activation Date"): "Only the owner of the key knows. Add a `[[key]]` entry to "
    "pqsift.toml.",
    ("Protocols", "Version"): "The configuration names a cipher suite only. Look in the server's "
    "settings.",
    ("Protocols", "Cipher Suites"): "Not set in the scanned files, so the library's defaults "
    "apply. List them with a TLS scanner.",
}
_FROM_FILE = "The file could not be parsed. Open it with `openssl x509 -text`."
_BLOCK_CIPHERS = ("AES", "3DES", "DES", "CAMELLIA", "ARIA", "SM4", "IDEA", "CAST5", "SEED",
                  "BLOWFISH", "RC2")  # fmt: skip
_KEY_MATERIALS = frozenset({"private-key", "public-key", "keystore"})


@dataclass
class Asset:
    """One cryptographic asset with its CERT-In elements; ``None`` marks a missing one."""

    kind: str
    values: dict[str, str | None]
    places: list[str] = field(default_factory=list)

    def missing(self) -> list[str]:
        return [name for name, value in self.values.items() if value is None]


@dataclass(frozen=True)
class Coverage:
    """How often one element is filled."""

    kind: str
    element: str
    filled: int
    missing: int

    @property
    def status(self) -> str:
        if not self.filled and not self.missing:
            return NOT_APPLICABLE
        if not self.missing:
            return "filled"
        return "partly filled" if self.filled else "missing"


def _kind(asset: CryptoAsset) -> str | None:
    if asset.usage_family == Family.LIBRARY:
        return None
    if asset.material == "certificate":
        return "Certificates"
    if asset.material in _KEY_MATERIALS:
        return "Keys"
    if asset.usage_family == Family.PROTOCOL or asset.algorithm.startswith(("TLS", "SSL")):
        return "Protocols"
    return "Algorithms"


def _algorithm(finding: Finding) -> dict[str, str | None]:
    from pqsift.emitters.cbom_emitter import family_of, primitive_of

    asset = finding.asset
    detail = asset.parameter_set or asset.curve or (str(asset.key_size) if asset.key_size else "")
    if detail and detail not in asset.algorithm:
        name = detail if detail.startswith(asset.algorithm) else f"{asset.algorithm}-{detail}"
    else:
        name = asset.algorithm
    name += f"-{asset.mode.upper()}" if asset.mode else ""
    name += f" with {asset.digest}" if asset.digest else ""
    primitive = primitive_of(finding)
    bits = classical_bits(asset)
    block = asset.algorithm.startswith(_BLOCK_CIPHERS)
    return {
        "Name": name,
        "Asset Type": "algorithm",
        "Primitive": None if primitive in {"unknown", "other"} else primitive,
        "Mode": asset.mode.lower() if asset.mode else (None if block else NOT_APPLICABLE),
        "Crypto Functions": ", ".join(functions(asset, family_of(finding))) or None,
        "Classical security level": f"{bits} bits" if bits else None,
        "OID": object_identifier(asset),
        "List": "yes",
    }


def _key(asset: CryptoAsset, record: KeyRecord | None) -> dict[str, str | None]:
    size = (
        asset.parameter_set or asset.curve or (f"{asset.key_size} bits" if asset.key_size else "")
    )
    return {
        "Name": f"{asset.algorithm} {asset.material}",
        "Asset Type": "key",
        "id": (record.id if record else None) or f"{asset.file_path}:{asset.line_number}",
        "state": record.state if record else None,
        "size": size or None,
        "Creation Date": record.created if record else None,
        "Activation Date": record.activated if record else None,
    }


def _protocol(asset: CryptoAsset) -> dict[str, str | None]:
    name, _, version = asset.algorithm.partition("-")
    suite = asset.algorithm.startswith("TLS_")
    if suite:
        # The suites of TLS 1.3 name no key exchange; those of older versions say WITH.
        version = "1.2 or older" if "_WITH_" in asset.algorithm else "1.3"
    return {
        "Name": "TLS" if suite else name,
        "Asset Type": "protocol",
        "Version": version or None,
        "Cipher Suites": asset.algorithm if suite else None,
        "OID": NOT_APPLICABLE,  # TLS and SSH have no registered OID
    }


def _certificate(asset: CryptoAsset) -> dict[str, str | None]:
    facts = asset.certificate
    suffix = PurePosixPath(asset.file_path.replace("\\", "/")).suffix
    oid = facts.signature_oid if facts else None
    signature = f"{SIGNATURE_NAMES.get(oid, 'unknown name')} ({oid})" if oid else None
    subject = facts.subject if facts else None
    if facts and facts.key and subject is None:
        subject = "(empty: the certificate names its hosts in an extension)"
    return {
        "Name": facts.subject if facts and facts.subject else asset.file_path,
        "Asset Type": "certificate",
        "Subject Name": subject,
        "Issuer Name": facts.issuer if facts else None,
        "Not Valid Before": facts.not_before if facts else None,
        "Not Valid After": asset.not_after,
        "Signature Algorithm Reference": signature,
        "Subject Public Key Reference": facts.key if facts else None,
        "Certificate Format": "X.509",
        "Certificate Extension": suffix or "none",
    }


def collect(cbom: CBOM) -> list[Asset]:
    """Every distinct asset. Equal algorithms are one asset with several places."""
    found: dict[tuple[str, ...], Asset] = {}
    for finding in cbom.sorted_findings():
        asset, kind = finding.asset, _kind(finding.asset)
        key: tuple[str, ...]
        if kind is None:
            continue
        place = f"{asset.file_path}:{asset.line_number}"
        if kind == "Certificates":
            facts = asset.certificate
            values = _certificate(asset)
            # A certificate gives several findings, and a keystore several certificates.
            key = (kind, place, facts.subject or "" if facts else "", asset.not_after or "")
        elif kind == "Keys":
            values, key = _key(asset, cbom.key_record(asset.file_path)), (kind, place)
        else:
            values = _protocol(asset) if kind == "Protocols" else _algorithm(finding)
            key = (kind, *(str(v) for v in values.values()))
        item = found.setdefault(key, Asset(kind, values))
        if place not in item.places:
            item.places.append(place)
    return sorted(found.values(), key=lambda a: list(ELEMENTS).index(a.kind))


def coverage(assets: Iterable[Asset]) -> list[Coverage]:
    """The 30 elements, each with how many assets fill it."""
    assets = list(assets)
    out = []
    for kind, elements in ELEMENTS.items():
        own = [a for a in assets if a.kind == kind]
        for element in elements:
            values = [a.values[element] for a in own]
            missing = sum(v is None for v in values)
            absent = sum(v == NOT_APPLICABLE for v in values)
            out.append(Coverage(kind, element, len(values) - missing - absent, missing))
    return out


def summary(cbom: CBOM) -> str:
    """One line for the terminal."""
    rows = coverage(collect(cbom))
    count = {s: sum(r.status == s for r in rows) for s in ("filled", "partly filled", "missing")}
    rest = len(rows) - sum(count.values())
    return (
        f"CERT-In minimum elements: {count['filled']} of {len(rows)} filled, "
        f"{count['partly filled']} partly, {count['missing']} missing, {rest} not applicable"
    )


def render_markdown(cbom: CBOM) -> str:
    """The report: coverage first, then what is missing and how to get it, then the assets."""
    assets = collect(cbom)
    rows = coverage(assets)
    lines = [
        "# CBOM against the CERT-In minimum elements",
        "",
        f"Target: {md_cell(cbom.target)}. pqsift {cbom.tool_version}, {cbom.generated_at}. "
        f"Scan coverage: {cbom.coverage}.",
        "",
        f"Guideline: {GUIDELINE}. CERT-In asks for CycloneDX or SPDX; the full inventory is in "
        "`cbom.json` (CycloneDX).",
        "",
        f"**{summary(cbom)}.**",
        "",
        "This report shows which elements a scan of the files could fill. It is not a "
        "certificate of compliance, and it lists only what pqsift found.",
        "",
        "| Asset type | Element | Status | Filled | Missing |",
        "| --- | --- | --- | ---: | ---: |",
    ]
    lines += [f"| {r.kind} | {r.element} | {r.status} | {r.filled} | {r.missing} |" for r in rows]
    gaps = [r for r in rows if r.missing]
    if gaps:
        lines += ["", "## What is missing", ""]
        for row in gaps:
            how = _HOW_TO_FILL.get((row.kind, row.element), _FROM_FILE)
            lines.append(f"- **{row.kind}, {row.element}** ({row.missing}): {how}")
    for kind, elements in ELEMENTS.items():
        own = [a for a in assets if a.kind == kind]
        if not own:
            continue
        shown = [e for e in elements if e not in {"Asset Type", "List"}]
        lines += [
            "",
            f"## {kind} ({len(own)})",
            "",
            "| " + " | ".join([*shown, "Found in"]) + " |",
            "| " + " | ".join(["---"] * (len(shown) + 1)) + " |",
        ]
        for asset in own:
            more = f" and {len(asset.places) - 3} more" if len(asset.places) > 3 else ""
            cells = [md_cell(asset.values[e] or "**missing**") for e in shown]
            places = ", ".join(md_cell(p) for p in asset.places[:3]) + more
            lines.append("| " + " | ".join([*cells, places]) + " |")
    return "\n".join(lines) + "\n"


__all__ = ["ELEMENTS", "GUIDELINE", "collect", "coverage", "render_markdown",
           "summary"]  # fmt: skip
