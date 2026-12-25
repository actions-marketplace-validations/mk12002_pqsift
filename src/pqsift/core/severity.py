"""Severity model: quantum risk, classical risk, HNDL heuristic, migration priority.

The scoring is a small deterministic decision procedure specified by a truth
table (tests/test_severity.py encodes it in full). Precedence:

1. Broken today outranks everything -> P0: broken algorithms, broken *usage*
   (ECB), and parameters below the 112-bit floor (RSA-1024, P-192).
   Two contexts soften a broken hash, because its collision weakness is not
   what the construction relies on: inside HMAC or a KDF -> P2; declared
   non-security by the code itself (``usedforsecurity=False``) -> P3.
2. Quantum-broken with HNDL exposure (key exchange, asymmetric encryption and
   TLS suites: captured ciphertext is decryptable once a quantum computer
   exists) -> P0. Quantum-broken without HNDL (signatures) -> P1.
3. Classically deprecated, or risky usage such as unauthenticated CBC -> P2.
4. Otherwise compliant -> NONE. AES-128 and SHA-256 land here: NIST IR 8547
   keeps them, and CNSA 2.0's stricter sizes are checked by ``--policy``.

The HNDL rule is a *heuristic*: it assumes key-exchange and asymmetric-
encryption traffic can be captured and stored, while signatures have little
retroactive value. It cannot see what data a given call actually protects.
"""

from __future__ import annotations

from pqsift.core.models import (
    KEY_PROTECTION,
    Assessment,
    ClassicalStatus,
    CryptoAsset,
    Family,
    Finding,
    Priority,
    QuantumStatus,
)
from pqsift.rules.algorithms import AlgorithmInfo
from pqsift.rules.names import CURVE_BITS

#: Families whose captured traffic/ciphertext retains value to a future
#: quantum-equipped adversary (harvest-now-decrypt-later).
_HNDL_FAMILIES = frozenset({Family.KEY_EXCHANGE, Family.ASYMMETRIC_CIPHER, Family.PROTOCOL})

_FAST_HASH = (
    "Here it seems to hash a password: any fast hash lets whoever steals the database try billions "
    "of guesses per second, so stored passwords need a deliberately slow one."
)

#: constructions whose security does not rest on the hash's collision resistance
_KEYED_FAMILIES = frozenset({Family.MAC, Family.KDF})

#: below these sizes the classical strength is under 112 bits
_MIN_MODULUS_BITS = 2048
_MIN_CURVE_BITS = 224
_MODULUS_ALGORITHMS = frozenset({"RSA", "DSA", "DH", "ELGAMAL"})

#: Weights used by the readiness score. Documented in every report.
_SCORE_WEIGHTS: dict[Priority, float] = {
    Priority.P0: 1.0,
    Priority.P1: 0.6,
    Priority.P2: 0.3,
    Priority.P3: 0.1,
    Priority.NONE: 0.0,
}

#: The highest score a project can have while a finding of this priority is open.
#: Without a ceiling, more SHA-256 calls would hide an RSA key.
_SCORE_CEILING: dict[Priority, int] = {
    Priority.P0: 49,
    Priority.P1: 74,
    Priority.P2: 89,
    Priority.P3: 99,
    Priority.NONE: 100,
}


def effective_family(asset: CryptoAsset, info: AlgorithmInfo) -> Family:
    """Family used for scoring: the detector's usage context wins over the table.

    Example: RSA defaults to asymmetric-cipher (HNDL-relevant), but a call
    site like ``Signature.getInstance("SHA256withRSA")`` pins it to
    signature usage, which is not HNDL-relevant.
    """
    return asset.usage_family or info.family


def hndl_relevant(family: Family) -> bool:
    """Whether the family's captured ciphertext is decryptable-later (heuristic)."""
    return family in _HNDL_FAMILIES


def weak_parameters(asset: CryptoAsset) -> str | None:
    """Describe a key size or curve below the 112-bit classical floor, if any."""
    if asset.algorithm in _MODULUS_ALGORITHMS and asset.key_size:
        if asset.key_size < _MIN_MODULUS_BITS:
            return f"{asset.key_size}-bit"
    bits = CURVE_BITS.get(asset.curve or "")
    if bits is not None and bits < _MIN_CURVE_BITS:
        return str(asset.curve)
    return None


def classical_risk(asset: CryptoAsset, info: AlgorithmInfo) -> ClassicalStatus:
    """Classical status of this *usage*: mode-of-operation flags override the algorithm.

    ECB mode is structurally broken usage regardless of the cipher; CBC
    without authentication is weak usage (padding-oracle prone) — flagged
    only when the algorithm itself is otherwise fine.
    """
    if asset.mode is not None:
        mode = asset.mode.upper()
        if mode == "ECB":
            return ClassicalStatus.BROKEN_USAGE
        if asset.material == KEY_PROTECTION:
            return info.classical_status  # standard key-file encryption: no oracle to ask
        if mode == "CBC" and info.classical_status == ClassicalStatus.SECURE:
            return ClassicalStatus.WEAK_USAGE
    if weak_parameters(asset):
        return ClassicalStatus.WEAK_PARAMETERS
    return info.classical_status


def quantum_risk(info: AlgorithmInfo) -> QuantumStatus:
    """Quantum status straight from the knowledge base."""
    return info.quantum_status


def assess(asset: CryptoAsset, info: AlgorithmInfo) -> Assessment:
    """Produce the full assessment for one asset. Pure and deterministic."""
    family = effective_family(asset, info)
    q = quantum_risk(info)
    c = classical_risk(asset, info)
    hndl = q == QuantumStatus.BROKEN and hndl_relevant(family)

    if c == ClassicalStatus.BROKEN and info.family == Family.HASH and not asset.security_use:
        priority = Priority.P3
        justification = (
            f"{asset.algorithm} is broken for security purposes, but this call declares "
            "itself non-security; confirm nothing relies on it resisting tampering."
        )
    elif c == ClassicalStatus.BROKEN and info.family == Family.HASH and family in _KEYED_FAMILIES:
        priority = Priority.P2
        justification = (
            f"{asset.algorithm} inside a {family.value.upper()} is not broken by collisions, but "
            f"{asset.algorithm} is being retired; move to SHA-256 or stronger."
        )
    elif c == ClassicalStatus.WEAK_PARAMETERS:
        priority = Priority.P0
        justification = (
            f"{weak_parameters(asset)} {asset.algorithm} is below the 112-bit security floor "
            "and already disallowed by NIST, independent of quantum computing."
        )
    elif c == ClassicalStatus.UNKNOWN:
        priority = Priority.P3
        justification = f"{asset.parameter_set or asset.algorithm} is {info.notes}"
    elif c in (ClassicalStatus.BROKEN, ClassicalStatus.BROKEN_USAGE):
        priority = Priority.P0
        if c == ClassicalStatus.BROKEN_USAGE:
            justification = (
                f"{asset.algorithm} in {asset.mode} mode is structurally unsafe today "
                "(identical plaintext blocks leak); switch to an AEAD mode such as GCM."
            )
        else:
            justification = (
                f"{asset.algorithm} is classically broken today, independent of "
                "quantum computing; replace immediately."
            )
        if asset.password_use:
            justification += f" {_FAST_HASH}"
    elif asset.password_use:
        priority = Priority.P2
        justification = f"{asset.algorithm} itself is sound. {_FAST_HASH}"
    elif q == QuantumStatus.BROKEN and hndl:
        priority = Priority.P0
        justification = (
            f"{asset.algorithm} {family.value} is broken by Shor's algorithm and "
            "captured ciphertext is decryptable later (harvest-now-decrypt-later)."
        )
    elif q == QuantumStatus.BROKEN:
        priority = Priority.P1
        justification = (
            f"{asset.algorithm} {family.value} is broken by Shor's algorithm; migrate "
            "before quantum capability arrives (no harvest-now-decrypt-later capture value)."
        )
        if asset.algorithm == "ECDSA" and asset.usage_family is None and asset.material is None:
            justification += (
                " The code does not say what this elliptic-curve key is for: if it agrees on "
                "keys (ECDH) rather than signs, treat it as P0."
            )
    elif c == ClassicalStatus.DEPRECATED:
        priority = Priority.P2
        justification = (
            f"{asset.algorithm} is deprecated for new use; plan migration to "
            f"{info.pqc_replacement or 'a modern replacement'}."
        )
    elif c == ClassicalStatus.WEAK_USAGE:
        priority = Priority.P2
        justification = (
            f"{asset.algorithm} in {asset.mode} mode without authentication is "
            "padding-oracle prone; use an AEAD mode (GCM or ChaCha20-Poly1305)."
        )
    elif q == QuantumStatus.WEAKENED:
        priority = Priority.P2
        justification = (
            f"{asset.algorithm} has too little margin to keep long term; move to "
            f"{info.pqc_replacement or 'stronger parameters'}."
        )
    else:
        priority = Priority.NONE
        justification = (
            f"{asset.algorithm} is acceptable today; its quantum exposure depends on the "
            "negotiated key exchange."
            if q == QuantumStatus.NA
            else f"{asset.algorithm} is quantum-resistant and classically secure."
        )

    return Assessment(
        quantum_status=q,
        classical_status=c,
        hndl_relevant=hndl,
        priority=priority,
        pqc_replacement=info.pqc_replacement,
        justification=justification,
    )


def unknown_assessment(asset: CryptoAsset, reason: str) -> Assessment:
    """Assessment for assets pqsift inventories without judging.

    Used for crypto libraries named in dependency manifests and unparseable
    key material: they belong in the CBOM, but inventing a risk grade for
    them would be false confidence.
    """
    return Assessment(
        quantum_status=QuantumStatus.NA,
        classical_status=ClassicalStatus.UNKNOWN,
        hndl_relevant=False,
        priority=Priority.NONE,
        pqc_replacement=None,
        justification=reason,
    )


def readiness_score(findings: list[Finding]) -> int:
    """Post-quantum readiness score, 0-100, transparently computed.

    Formula: ``ceiling * (1 - sum(weight(priority)) / count(findings))`` with
    weights P0=1.0, P1=0.6, P2=0.3, P3=0.1, compliant=0. The ceiling is 49
    while a P0 finding is open, else 74 for P1, 89 for P2, 99 for P3 and 100.
    It keeps harmless calls from hiding a serious one. An empty scan (no
    crypto found) scores 100 — there is nothing to migrate. Findings marked
    accepted in pqsift.toml are excluded entirely (they are consciously
    owned risks, and the acceptance reason is visible in every report). The
    formula is printed alongside the score in every report; it measures the
    severity-weighted share of findings, not real-world breach likelihood.
    Gate on priorities (``--fail-on``), never on the score.
    """
    active = [f for f in findings if f.accepted_reason is None]
    if not active:
        return 100
    penalty = sum(_SCORE_WEIGHTS[f.assessment.priority] for f in active)
    ceiling = min(_SCORE_CEILING[f.assessment.priority] for f in active)
    return round(ceiling * (1 - penalty / len(active)))
