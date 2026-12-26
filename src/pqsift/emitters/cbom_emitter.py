"""CycloneDX CBOM JSON emitter: 1.6 by default, 1.7 on request.

Determinism contract: given the same findings, the emitted document is
byte-identical across runs except for the single ``metadata.timestamp``
field. Components are ordered by the canonical Finding sort key (priority,
path, line, algorithm) and all dicts are built in fixed insertion order.

Fields whose values pqsift cannot ground (e.g. the security level of an RSA
key of unknown size) are omitted rather than guessed. ``cryptoFunctions`` says
what an algorithm can do, not which of it the code calls.

1.7 adds a registry of algorithm-family and curve names. RSA gets no family,
because the registry splits it by padding, which a key alone does not tell.
"""

from __future__ import annotations

import json
import re
import uuid
from collections import Counter
from pathlib import PurePosixPath

from pqsift.core.deadlines import MANDATES, Mandate, due_text, key_establishment
from pqsift.core.facts import SIGNATURE_NAMES, classical_bits, functions, object_identifier
from pqsift.core.models import (
    CBOM,
    KEY_PROTECTION,
    CryptoAsset,
    Family,
    Finding,
    KeyRecord,
    Priority,
    QuantumStatus,
)
from pqsift.rules.algorithms import lookup

#: family -> CycloneDX algorithmProperties.primitive
_PRIMITIVES: dict[Family, str] = {
    Family.SYMMETRIC_CIPHER: "block-cipher",
    Family.ASYMMETRIC_CIPHER: "pke",
    Family.SIGNATURE: "signature",
    Family.KEY_EXCHANGE: "key-agree",
    Family.HASH: "hash",
    Family.KDF: "kdf",
    Family.MAC: "mac",
    Family.RNG: "drbg",
    Family.PROTOCOL: "other",
    Family.KEY_MATERIAL: "other",
    Family.LIBRARY: "other",
}

#: algorithm-level primitive overrides where the family is too coarse
_PRIMITIVE_OVERRIDES = {
    "CHACHA20": "stream-cipher",
    "RC4": "stream-cipher",
    "ML-KEM": "kem",
    "HQC": "kem",
    "FRODOKEM": "kem",
    "CLASSIC-MCELIECE": "kem",
    "X25519MLKEM768": "combiner",
    "SecP256r1MLKEM768": "combiner",
    "SecP384r1MLKEM1024": "combiner",
    "sntrup761x25519": "combiner",
    "UNKNOWN": "unknown",
}

_MODES = frozenset({"cbc", "ecb", "ccm", "gcm", "cfb", "ofb", "ctr"})

#: NIST security categories (FIPS 203/204/205, IR 8547); Shor-broken is 0
_QUANTUM_LEVELS = {
    "AES-128": 1,
    "AES-192": 3,
    "AES-256": 5,
    "SHA-256": 2,
    "SHA-384": 4,
    "SHA-512": 5,
    "ML-KEM-512": 1,
    "ML-KEM-768": 3,
    "ML-KEM-1024": 5,
    "ML-DSA-44": 2,
    "ML-DSA-65": 3,
    "ML-DSA-87": 5,
}


#: canonical name -> CycloneDX 1.7 ``algorithmFamiliesEnum``
_ALGORITHM_FAMILIES = {
    "AES": "AES", "AES-128": "AES", "AES-192": "AES", "AES-256": "AES", "3DES": "3DES", "DES": "DES",
    "RC2": "RC2", "RC4": "RC4", "BLOWFISH": "Blowfish", "CHACHA20": "ChaCha20", "CAMELLIA": "CAMELLIA",
    "ARIA": "ARIA", "SM4": "SM4", "IDEA": "IDEA", "CAST5": "CAST5", "SEED": "SEED",
    "MD2": "MD2", "MD4": "MD4", "MD5": "MD5", "SHA-1": "SHA-1", "SHA-224": "SHA-2", "SHA-256": "SHA-2",
    "SHA-384": "SHA-2", "SHA-512": "SHA-2", "SHA-3": "SHA-3", "SM3": "SM3", "RIPEMD-160": "RIPEMD",
    "BLAKE2": "BLAKE2", "BLAKE3": "BLAKE3", "HMAC": "HMAC", "CMAC": "CMAC", "POLY1305": "Poly1305",
    "HKDF": "HKDF", "PBKDF2": "PBKDF2", "ARGON2": "Argon2", "SCRYPT": "scrypt", "BCRYPT": "bcrypt",
    "DH": "FFDH", "ECDH": "ECDH", "ECDSA": "ECDSA", "EDDSA": "EdDSA", "DSA": "DSA", "ELGAMAL": "ElGamal",
    "SM2": "SM2", "ML-KEM": "ML-KEM", "ML-DSA": "ML-DSA", "SLH-DSA": "SLH-DSA", "FALCON": "Falcon",
    "LMS": "LMS", "XMSS": "XMSS", "HQC": "HQC", "FRODOKEM": "FrodoKEM",
    "CLASSIC-MCELIECE": "Classic-McEliece",
}  # fmt: skip

#: canonical curve -> CycloneDX 1.7 ``ellipticCurvesEnum``
_CURVES = {
    **{name: f"nist/{name}" for name in ("P-192", "P-224", "P-256", "P-384", "P-521")},
    **{f"brainpoolP{n}r1": f"brainpool/brainpoolP{n}r1" for n in (256, 384, 512)},
    "secp256k1": "secg/secp256k1",
    "X25519": "other/Curve25519",
    "X448": "other/Curve448",
    "Ed25519": "other/Ed25519",
    "Ed448": "other/Ed448",
}

SPEC_VERSIONS = ("1.6", "1.7")


def family_of(finding: Finding) -> Family:
    """What the algorithm is used for here, or its usual family."""
    if finding.asset.usage_family is not None:
        return finding.asset.usage_family
    info = lookup(finding.asset.algorithm)
    return info.family if info else Family.LIBRARY


def primitive_of(finding: Finding) -> str:
    """The CycloneDX primitive."""
    override = _PRIMITIVE_OVERRIDES.get(finding.asset.algorithm)
    return override or _PRIMITIVES[family_of(finding)]


def _algorithm_properties(finding: Finding, spec: str) -> dict:
    asset = finding.asset
    properties: dict = {"primitive": primitive_of(finding)}
    if spec != "1.6" and asset.algorithm in _ALGORITHM_FAMILIES:
        properties["algorithmFamily"] = _ALGORITHM_FAMILIES[asset.algorithm]
    parameter_set = asset.parameter_set or (str(asset.key_size) if asset.key_size else None)
    if parameter_set:
        properties["parameterSetIdentifier"] = parameter_set
    if asset.curve and spec != "1.6" and asset.curve in _CURVES:
        properties["ellipticCurve"] = _CURVES[asset.curve]
    elif asset.curve:
        properties["curve"] = asset.curve
    if asset.mode:
        mode = asset.mode.lower()
        properties["mode"] = mode if mode in _MODES else "other"
    if does := functions(asset, family_of(finding)):
        properties["cryptoFunctions"] = list(does)
    if (bits := classical_bits(asset)) is not None:
        properties["classicalSecurityLevel"] = bits
    level = _QUANTUM_LEVELS.get(asset.parameter_set or asset.algorithm)
    if finding.assessment.quantum_status == QuantumStatus.BROKEN:
        level = 0
    if level is not None:
        properties["nistQuantumSecurityLevel"] = level
    return properties


def _certificate_properties(asset: CryptoAsset) -> dict:
    facts = asset.certificate
    values = {
        "subjectName": facts.subject if facts else None,
        "issuerName": facts.issuer if facts else None,
        "notValidBefore": f"{facts.not_before}T00:00:00Z" if facts and facts.not_before else None,
        "notValidAfter": f"{asset.not_after}T00:00:00Z" if asset.not_after else None,
        "certificateFormat": "X.509",
        "certificateExtension": PurePosixPath(asset.file_path.replace("\\", "/")).suffix[1:],
    }
    return {name: value for name, value in values.items() if value}


def _crypto_properties(finding: Finding, spec: str, record: KeyRecord | None) -> dict:
    asset = finding.asset
    result: dict = {
        "assetType": "algorithm",
        "algorithmProperties": _algorithm_properties(finding, spec),
    }
    if asset.material == "certificate":
        result["assetType"] = "certificate"
        result["certificateProperties"] = _certificate_properties(asset)
    elif asset.material not in (None, KEY_PROTECTION):
        result["assetType"] = "related-crypto-material"
        kind = asset.material if asset.material in ("private-key", "public-key") else "other"
        result["relatedCryptoMaterialProperties"] = {"type": kind}
        if asset.key_size:
            result["relatedCryptoMaterialProperties"]["size"] = asset.key_size
        if record is not None:
            known = {
                "id": record.id,
                "state": record.state,
                "creationDate": f"{record.created}T00:00:00Z" if record.created else None,
                "activationDate": f"{record.activated}T00:00:00Z" if record.activated else None,
            }
            result["relatedCryptoMaterialProperties"] |= {k: v for k, v in known.items() if v}
    elif asset.usage_family == Family.PROTOCOL:
        result["assetType"] = "protocol"
        version = re.fullmatch(r"(?:TLS|SSL)-(\d\.\d)", asset.algorithm)
        result["protocolProperties"] = {"type": "tls"}
        if version:
            result["protocolProperties"]["version"] = version.group(1)
        elif asset.algorithm.startswith("TLS_"):
            result["protocolProperties"]["cipherSuites"] = [{"name": asset.algorithm}]
    if result["assetType"] == "algorithm" and (oid := object_identifier(asset)):
        result["oid"] = oid
    return result


def _component(
    finding: Finding, mandate: Mandate, refs: Counter[str], spec: str, record: KeyRecord | None
) -> dict:
    asset, assessment = finding.asset, finding.assessment
    ref = f"{asset.algorithm}@{asset.file_path}:{asset.line_number}"
    refs[ref] += 1
    if refs[ref] > 1:
        ref += f"#{refs[ref]}"
    if asset.usage_family == Family.LIBRARY:
        component: dict = {"type": "library", "bom-ref": ref, "name": asset.algorithm}
    else:
        component = {
            "type": "cryptographic-asset",
            "bom-ref": ref,
            "name": asset.algorithm,
            "cryptoProperties": _crypto_properties(finding, spec, record),
        }
    component["evidence"] = {
        "occurrences": [{"location": asset.file_path, "line": asset.line_number}]
    }
    properties = [
        {"name": "pqsift:quantumStatus", "value": assessment.quantum_status.value},
        {"name": "pqsift:classicalStatus", "value": assessment.classical_status.value},
        {"name": "pqsift:hndl", "value": "true" if assessment.hndl_relevant else "false"},
        {"name": "pqsift:priority", "value": assessment.priority.value},
        {"name": "pqsift:confidence", "value": asset.confidence.value},
        {"name": "pqsift:justification", "value": assessment.justification},
        {"name": "pqsift:detector", "value": asset.detector},
    ]
    if assessment.pqc_replacement:
        properties.append({"name": "pqsift:pqcReplacement", "value": assessment.pqc_replacement})
    if asset.digest:
        properties.append({"name": "pqsift:digest", "value": asset.digest})
    due = due_text(finding, mandate)
    if due:
        properties.append({"name": "pqsift:deadline", "value": due})
    if finding.accepted_reason is not None:
        properties.append({"name": "pqsift:accepted", "value": "true"})
        properties.append({"name": "pqsift:acceptedReason", "value": finding.accepted_reason})
    if facts := asset.certificate:
        if facts.signature_oid:
            name = SIGNATURE_NAMES.get(facts.signature_oid, "unknown")
            text = f"{name} ({facts.signature_oid})"
            properties.append({"name": "pqsift:certificateSignature", "value": text})
        if facts.key:
            properties.append({"name": "pqsift:certificateKey", "value": facts.key})
    if asset.snippet:
        properties.append({"name": "pqsift:snippet", "value": asset.snippet})
    if asset.note:
        properties.append({"name": "pqsift:note", "value": asset.note})
    component["properties"] = properties
    return component


def emit(cbom: CBOM, spec: str = "1.6") -> str:
    """Serialize the CBOM to a deterministic CycloneDX JSON string."""
    if spec not in SPEC_VERSIONS:
        raise ValueError(f"unsupported CycloneDX version: {spec}")
    findings = cbom.sorted_findings()
    counts = cbom.priority_counts()
    summary = " ".join(
        f"{p.value}={counts[p]}"
        for p in (Priority.P0, Priority.P1, Priority.P2, Priority.P3, Priority.NONE)
    )
    score = "not analyzed" if cbom.readiness is None else str(cbom.readiness)
    refs: Counter[str] = Counter()
    mandate = MANDATES[cbom.mandate]
    components = [
        _component(f, mandate, refs, spec, cbom.key_record(f.asset.file_path)) for f in findings
    ]
    readiness = key_establishment(cbom)
    content = json.dumps(components, sort_keys=True, ensure_ascii=False)
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": spec,
        # derived from the content, so identical scans keep an identical serial
        "serialNumber": f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, 'pqsift:' + content)}",
        "version": 1,
        "metadata": {
            "timestamp": cbom.generated_at,
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "publisher": "Mohit Kumar",
                        "name": "pqsift",
                        "version": cbom.tool_version,
                    }
                ]
            },
        },
        "components": components,
        "properties": [
            {"name": "pqsift:readinessScore", "value": score},
            {"name": "pqsift:coverage", "value": cbom.coverage},
            {"name": "pqsift:summary", "value": summary},
            {
                "name": "pqsift:accepted",
                "value": str(sum(1 for f in findings if f.accepted_reason is not None)),
            },
            {"name": "pqsift:mandate", "value": mandate.name},
            {
                "name": "pqsift:keyEstablishment",
                "value": f"vulnerable={readiness.vulnerable} hybrid={readiness.hybrid} "
                f"post-quantum={readiness.post_quantum}",
            },
            {"name": "pqsift:filesScanned", "value": str(cbom.stats.files_scanned)},
            {"name": "pqsift:filesSkipped", "value": str(cbom.stats.files_skipped)},
        ],
    }
    return json.dumps(document, indent=2, ensure_ascii=False) + "\n"
