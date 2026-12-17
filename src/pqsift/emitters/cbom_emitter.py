"""CycloneDX 1.6 CBOM JSON emitter.

Determinism contract: given the same findings, the emitted document is
byte-identical across runs except for the single ``metadata.timestamp``
field. Components are ordered by the canonical Finding sort key (priority,
path, line, algorithm) and all dicts are built in fixed insertion order.

Fields whose values pqsift cannot ground (e.g. ``classicalSecurityLevel``)
are omitted rather than guessed.
"""

from __future__ import annotations

import json
import re
import uuid
from collections import Counter

from pqsift.core.deadlines import MANDATES, Mandate, due_text, key_establishment
from pqsift.core.models import CBOM, KEY_PROTECTION, Family, Finding, Priority, QuantumStatus
from pqsift.core.severity import readiness_score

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


def _primitive(finding: Finding) -> str:
    override = _PRIMITIVE_OVERRIDES.get(finding.asset.algorithm)
    if override:
        return override
    family = finding.asset.usage_family
    if family is None:
        from pqsift.rules.algorithms import lookup

        info = lookup(finding.asset.algorithm)
        family = info.family if info else Family.LIBRARY
    return _PRIMITIVES[family]


def _algorithm_properties(finding: Finding) -> dict:
    asset = finding.asset
    properties: dict = {"primitive": _primitive(finding)}
    parameter_set = asset.parameter_set or (str(asset.key_size) if asset.key_size else None)
    if parameter_set:
        properties["parameterSetIdentifier"] = parameter_set
    if asset.curve:
        properties["curve"] = asset.curve
    if asset.mode:
        mode = asset.mode.lower()
        properties["mode"] = mode if mode in _MODES else "other"
    level = _QUANTUM_LEVELS.get(asset.parameter_set or asset.algorithm)
    if finding.assessment.quantum_status == QuantumStatus.BROKEN:
        level = 0
    if level is not None:
        properties["nistQuantumSecurityLevel"] = level
    return properties


def _crypto_properties(finding: Finding) -> dict:
    asset = finding.asset
    result: dict = {"assetType": "algorithm", "algorithmProperties": _algorithm_properties(finding)}
    if asset.material == "certificate":
        result["assetType"] = "certificate"
        if asset.not_after:
            result["certificateProperties"] = {"notValidAfter": f"{asset.not_after}T00:00:00Z"}
    elif asset.material not in (None, KEY_PROTECTION):
        result["assetType"] = "related-crypto-material"
        kind = asset.material if asset.material in ("private-key", "public-key") else "other"
        result["relatedCryptoMaterialProperties"] = {"type": kind}
        if asset.key_size:
            result["relatedCryptoMaterialProperties"]["size"] = asset.key_size
    elif asset.usage_family == Family.PROTOCOL:
        result["assetType"] = "protocol"
        version = re.fullmatch(r"(?:TLS|SSL)-(\d\.\d)", asset.algorithm)
        result["protocolProperties"] = {"type": "tls"}
        if version:
            result["protocolProperties"]["version"] = version.group(1)
        elif asset.algorithm.startswith("TLS_"):
            result["protocolProperties"]["cipherSuites"] = [{"name": asset.algorithm}]
    return result


def _component(finding: Finding, mandate: Mandate, refs: Counter[str]) -> dict:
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
            "cryptoProperties": _crypto_properties(finding),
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
    if asset.snippet:
        properties.append({"name": "pqsift:snippet", "value": asset.snippet})
    if asset.note:
        properties.append({"name": "pqsift:note", "value": asset.note})
    component["properties"] = properties
    return component


def emit(cbom: CBOM) -> str:
    """Serialize the CBOM to a deterministic CycloneDX 1.6 JSON string."""
    findings = cbom.sorted_findings()
    counts = cbom.priority_counts()
    summary = " ".join(
        f"{p.value}={counts[p]}"
        for p in (Priority.P0, Priority.P1, Priority.P2, Priority.P3, Priority.NONE)
    )
    refs: Counter[str] = Counter()
    mandate = MANDATES[cbom.mandate]
    components = [_component(f, mandate, refs) for f in findings]
    readiness = key_establishment(cbom)
    content = json.dumps(components, sort_keys=True, ensure_ascii=False)
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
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
            {"name": "pqsift:readinessScore", "value": str(readiness_score(findings))},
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
