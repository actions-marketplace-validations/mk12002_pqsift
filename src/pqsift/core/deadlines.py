"""Official migration dates, attached to findings.

Every date here was read in NIST IR 8547 (final, October 2026), which states
both NIST's own transition schedule and the dates set for US federal systems
by Executive Order 14412 and OMB Memorandum M-26-15:

- quantum-vulnerable public-key algorithms: deprecated after 2030, disallowed
  after 2035 (Tables 2 and 4);
- high value assets and high impact federal systems: post-quantum key
  establishment by 2030-12-31 and signatures by 2031-12-31 (section 4);
- TLS 1.3 support by 2030-01-02 for federal agencies (section 4);
- 112-bit symmetric standards disallowed in 2030, SHA-1 after 2030
  (section 4.1.3).

Two dates have already passed and come from other NIST documents:

- encrypting with 3DES: disallowed after 2023-12-31 (SP 800-131A Rev. 2).
  Decrypting existing data stays allowed;
- signing with DSA: FIPS 186-5 dropped it, and FIPS 186-4 was withdrawn on
  2024-02-03. Verifying existing signatures stays allowed.

The scan cannot always tell encrypting from decrypting, so it assumes the
stricter case. Record a decrypt-only or verify-only use as accepted.

India's dates come from the roadmap of the task force of the National Quantum Mission
("Quantum-Safe Ecosystem in India: Roadmap to Quantum Resiliency", Department of Science &
Technology, May 2026). It sets three milestones: foundations, high-priority systems, full
migration. A scan cannot tell which system is a high priority, so findings carry the last
date. The roadmap is a recommendation of the task force, not a law.

The other dates describe obligations of US federal systems. For everyone else they are
the most widely used planning reference, not law.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date

from pqsift.core.models import (
    CBOM,
    ClassicalStatus,
    Family,
    Finding,
    Priority,
    QuantumStatus,
)
from pqsift.rules.algorithms import lookup

_END_2030 = date(2030, 12, 31)
_END_2031 = date(2031, 12, 31)
_END_2029 = date(2029, 12, 31)
_END_2033 = date(2033, 12, 31)
_END_2035 = date(2035, 12, 31)
_UNSAFE_TODAY = frozenset(
    {ClassicalStatus.BROKEN, ClassicalStatus.BROKEN_USAGE, ClassicalStatus.WEAK_PARAMETERS}
)
_RETIRED_2030 = frozenset({"SHA-1", "SHA-224"})
_DISALLOWED = {"3DES": date(2023, 12, 31), "DSA": date(2024, 2, 3)}
_HYBRIDS = frozenset(
    {"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "sntrup761x25519"}
)


@dataclass(frozen=True)
class Mandate:
    """A named schedule: the last day each kind of vulnerable use is acceptable."""

    key: str
    name: str
    key_establishment: date
    signatures: date
    basis: str

    def due(self, finding: Finding) -> date | None:
        """Last acceptable day for this finding, or None when no date applies."""
        if finding.asset.usage_family == Family.LIBRARY:
            return None
        passed = disallowed_since(finding)
        if passed:
            return passed
        if finding.assessment.quantum_status == QuantumStatus.BROKEN:
            if _family(finding) == Family.SIGNATURE:
                return self.signatures
            return self.key_establishment
        if finding.asset.algorithm in _RETIRED_2030 and finding.asset.security_use:
            return _END_2030
        return None


def disallowed_since(finding: Finding) -> date | None:
    """The day NIST stopped allowing this algorithm for new data, if it has passed."""
    algorithm = finding.asset.algorithm
    return _DISALLOWED.get("3DES" if "_3DES_" in algorithm else algorithm)


MANDATES: dict[str, Mandate] = {
    "nist": Mandate(
        "nist",
        "NIST IR 8547",
        _END_2035,
        _END_2035,
        "deprecated after 2030, disallowed after 2035",
    ),
    "us-federal": Mandate(
        "us-federal",
        "US federal high-value systems (EO 14412 / OMB M-26-15)",
        _END_2030,
        _END_2031,
        "post-quantum key establishment by 2030-12-31, signatures by 2031-12-31",
    ),
    "india-cii": Mandate(
        "india-cii",
        "India task force roadmap, critical information infrastructure",
        _END_2029,
        _END_2029,
        "foundations by 2027-12-31, high-priority systems by 2028-12-31, full migration by "
        "2029-12-31; a recommendation, not a law",
    ),
    "india": Mandate(
        "india",
        "India task force roadmap, other enterprises",
        _END_2033,
        _END_2033,
        "foundations by 2028-12-31, high-priority systems by 2030-12-31, full migration by "
        "2033-12-31; a recommendation, not a law",
    ),
}


def _family(finding: Finding) -> Family | None:
    if finding.asset.usage_family is not None:
        return finding.asset.usage_family
    info = lookup(finding.asset.algorithm)
    return info.family if info else None


def due_text(finding: Finding, mandate: Mandate) -> str | None:
    """``now``, an ISO date, or None. ``now`` is for what is already unsafe."""
    if finding.asset.usage_family == Family.LIBRARY or finding.accepted_reason is not None:
        return None
    if finding.assessment.classical_status in _UNSAFE_TODAY and (
        finding.assessment.priority == Priority.P0
    ):
        return "now"
    if disallowed_since(finding):
        return "now"
    due = mandate.due(finding)
    return due.isoformat() if due else None


def overdue(findings: list[Finding], mandate: Mandate, as_of: date) -> list[Finding]:
    """Unaccepted findings whose last acceptable day is before ``as_of``."""
    late = []
    for finding in findings:
        due = mandate.due(finding)
        if finding.accepted_reason is None and due is not None and due < as_of:
            late.append(finding)
    return late


@dataclass(frozen=True)
class KeyEstablishment:
    """How far key establishment has moved to post-quantum."""

    vulnerable: int
    hybrid: int
    post_quantum: int

    @property
    def total(self) -> int:
        return self.vulnerable + self.hybrid + self.post_quantum

    @property
    def percent_ready(self) -> int | None:
        """Share of key-establishment uses that are quantum-safe; None if there are none."""
        if not self.total:
            return None
        return 100 * (self.hybrid + self.post_quantum) // self.total


def key_establishment(cbom: CBOM) -> KeyEstablishment:
    """Count key-establishment uses by post-quantum status."""
    vulnerable = hybrid = safe = 0
    for finding in cbom.findings:
        if finding.accepted_reason is not None:
            continue
        if finding.assessment.hndl_relevant:
            vulnerable += 1
        elif finding.asset.algorithm in _HYBRIDS:
            hybrid += 1
        elif (
            _family(finding) == Family.KEY_EXCHANGE
            and finding.assessment.quantum_status == QuantumStatus.SAFE
            and finding.assessment.priority == Priority.NONE
        ):
            safe += 1
    return KeyEstablishment(vulnerable, hybrid, safe)
