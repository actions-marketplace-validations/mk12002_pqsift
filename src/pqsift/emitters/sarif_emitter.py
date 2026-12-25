"""SARIF 2.1.0 emitter for CI code-scanning integration.

Rule ids are ``PQSIFT-<ALGORITHM>``; every result carries a physical
location (file + start line). Priorities map onto SARIF levels:
P0/P1 -> error, P2 -> warning, P3 -> note, compliant/informational -> none.
Each rule carries ``security-severity`` so GitHub can rank it, and each result
a fingerprint that survives code moving up or down a file.
SARIF output contains no timestamp at all, so it is fully deterministic.
"""

from __future__ import annotations

import hashlib
import json
from collections import Counter

from pqsift.core.deadlines import MANDATES, Mandate, due_text
from pqsift.core.models import CBOM, Finding, Priority
from pqsift.rules.algorithms import lookup

_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

_LEVELS: dict[Priority, str] = {
    Priority.P0: "error",
    Priority.P1: "error",
    Priority.P2: "warning",
    Priority.P3: "note",
    Priority.NONE: "none",
}


#: GitHub code scanning reads this as a CVSS-like band; it is pqsift's own
#: priority on that scale, not a CVSS score.
_SECURITY_SEVERITY: dict[Priority, str] = {
    Priority.P0: "9.0",
    Priority.P1: "7.0",
    Priority.P2: "5.0",
    Priority.P3: "3.0",
}


def _rule_id(finding: Finding) -> str:
    return "PQSIFT-" + finding.asset.algorithm.upper().replace(" ", "-").replace("/", "-")


def _rule(finding: Finding) -> dict:
    info = lookup(finding.asset.algorithm)
    description = (
        info.notes
        if info
        else "Cryptographic component inventoried by pqsift (no knowledge-base judgment)."
    )
    rule: dict = {
        "id": _rule_id(finding),
        "name": finding.asset.algorithm,
        "shortDescription": {"text": f"Use of {finding.asset.algorithm}"},
        "fullDescription": {"text": description},
        "defaultConfiguration": {"level": _LEVELS[finding.assessment.priority]},
    }
    severity = _SECURITY_SEVERITY.get(finding.assessment.priority)
    rule["properties"] = {"tags": ["security", "cryptography", "post-quantum"]}
    if severity:
        rule["properties"]["security-severity"] = severity
    if finding.assessment.pqc_replacement:
        rule["help"] = {"text": f"Migration target: {finding.assessment.pqc_replacement}"}
    return rule


def _message(finding: Finding) -> str:
    parts = [finding.assessment.justification]
    if finding.assessment.pqc_replacement:
        parts.append(f"Replace with: {finding.assessment.pqc_replacement}.")
    parts.append(f"Confidence: {finding.asset.confidence.value}.")
    return " ".join(parts)


def _fingerprint(finding: Finding, seen: Counter[str]) -> str:
    """Stable identity of a finding: rule, file and code, but not the line number."""
    asset = finding.asset
    identity = "\n".join((_rule_id(finding), asset.file_path, asset.snippet))
    seen[identity] += 1
    return hashlib.sha256(f"{identity}\n{seen[identity]}".encode()).hexdigest()[:32]


def _result(finding: Finding, mandate: Mandate, seen: Counter[str]) -> dict:
    asset = finding.asset
    result: dict = {
        "ruleId": _rule_id(finding),
        "level": _LEVELS[finding.assessment.priority],
        "message": {"text": _message(finding)},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": asset.file_path},
                    "region": {"startLine": max(asset.line_number, 1)},
                }
            }
        ],
        "partialFingerprints": {"pqsiftFinding/v1": _fingerprint(finding, seen)},
        "properties": {
            "priority": finding.assessment.priority.value,
            "quantumStatus": finding.assessment.quantum_status.value,
            "classicalStatus": finding.assessment.classical_status.value,
            "hndl": finding.assessment.hndl_relevant,
            "confidence": asset.confidence.value,
            "detector": asset.detector,
        },
    }
    due = due_text(finding, mandate)
    if due:
        result["properties"]["deadline"] = due
    if finding.accepted_reason is not None:
        # SARIF-standard suppression: code-scanning UIs hide these by default
        result["suppressions"] = [{"kind": "external", "justification": finding.accepted_reason}]
    return result


def emit(cbom: CBOM) -> str:
    """Serialize the scan to a deterministic SARIF 2.1.0 document."""
    findings = cbom.sorted_findings()
    rules: dict[str, dict] = {}
    for finding in findings:
        rules.setdefault(_rule_id(finding), _rule(finding))
    mandate, seen = MANDATES[cbom.mandate], Counter[str]()
    document = {
        "$schema": _SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "pqsift",
                        "organization": "Mohit Kumar",
                        "version": cbom.tool_version,
                        "informationUri": "https://github.com/mk12002/pqsift",
                        "rules": [rules[k] for k in sorted(rules)],
                    }
                },
                "results": [_result(f, mandate, seen) for f in findings],
                "properties": {"coverage": cbom.coverage},
            }
        ],
    }
    return json.dumps(document, indent=2, ensure_ascii=False) + "\n"
