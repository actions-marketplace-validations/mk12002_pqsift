"""Policy packs: evaluate a scan against a named compliance profile.

A policy violation is not a new severity judgment: it says "this is not in the
profile's allowed set", nothing more. Each profile has an algorithm allowlist
and may add a rule about parameters (``ML-KEM-1024``, ``P-384``, key sizes).
A parameter the scan could not determine is never counted as a violation; the
caveat printed with every result says so.

Profiles judge only the primitive families they actually specify. Library
inventory and unparseable material are out of scope: flagging them would
overclaim.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from pqsift.core.models import CryptoAsset, Family, Finding
from pqsift.core.severity import weak_parameters
from pqsift.rules.algorithms import lookup

#: default families a policy judges (effective family, i.e. usage context wins)
_DEFAULT_POLICY_FAMILIES = frozenset(
    {
        Family.SYMMETRIC_CIPHER,
        Family.ASYMMETRIC_CIPHER,
        Family.SIGNATURE,
        Family.KEY_EXCHANGE,
        Family.HASH,
    }
)


@dataclass(frozen=True)
class PolicyViolation:
    """One finding that falls outside the policy's allowed algorithm set."""

    finding: Finding
    message: str


@dataclass(frozen=True)
class Policy:
    """A named allowlist profile.

    ``families`` is the set of cryptographic families this profile actually
    governs; findings in other families are out of scope (flagging them would
    overclaim). It defaults to ciphers/asymmetric/signature/key-exchange/hash
    — a profile that governs only a subset can narrow it.
    """

    name: str
    description: str
    allowed: frozenset[str]
    caveat: str
    families: frozenset[Family] = _DEFAULT_POLICY_FAMILIES
    #: what is wrong with an allowed algorithm's parameters, or None
    parameters: Callable[[CryptoAsset], str | None] = lambda asset: None
    #: replaces the allowlist when the profile is about exposure, not a list
    rule: Callable[[Finding], str | None] | None = None

    def judge(self, finding: Finding) -> str | None:
        """Why this finding violates the profile, or None."""
        if self.rule is not None:
            return self.rule(finding)
        asset = finding.asset
        family = asset.usage_family
        if family is None:
            info = lookup(asset.algorithm)
            family = info.family if info else None
        if family not in self.families:
            return None
        if asset.algorithm not in self.allowed:
            return f"is not in the {self.name} algorithm set"
        return self.parameters(asset)

    def evaluate(self, findings: list[Finding]) -> list[PolicyViolation]:
        """Violations, in the findings' (already deterministic) order."""
        violations: list[PolicyViolation] = []
        for finding in findings:
            if finding.accepted_reason is not None:
                continue  # consciously accepted risks are gated by pqsift.toml
            problem = self.judge(finding)
            if problem:
                asset = finding.asset
                name = asset.parameter_set or asset.algorithm
                message = f"{name} at {asset.file_path}:{asset.line_number} {problem}"
                violations.append(PolicyViolation(finding=finding, message=message))
        return violations


def _cnsa2_parameters(asset: CryptoAsset) -> str | None:
    required = {"ML-KEM": "ML-KEM-1024", "ML-DSA": "ML-DSA-87"}.get(asset.algorithm)
    if required and asset.parameter_set and asset.parameter_set != required:
        return f"is below the CNSA 2.0 parameter set ({required})"
    return None


def _cnsa1_parameters(asset: CryptoAsset) -> str | None:
    if asset.curve and asset.curve != "P-384":
        return f"uses curve {asset.curve}; CNSA 1.0 requires P-384"
    if asset.algorithm in ("RSA", "DH") and asset.key_size and asset.key_size < 3072:
        return f"is {asset.key_size}-bit; CNSA 1.0 requires at least 3072"
    return None


def _fips_parameters(asset: CryptoAsset) -> str | None:
    weak = weak_parameters(asset)
    if weak:
        return f"({weak}) is below the 112-bit security floor"
    if asset.algorithm == "ECDH" and asset.curve in ("X25519", "X448"):
        return f"uses {asset.curve}, which is not an approved key-agreement curve"
    return None


def _quantum_vulnerable_kex(finding: Finding) -> str | None:
    if finding.assessment.hndl_relevant:
        return "establishes keys or encrypts with quantum-vulnerable public-key cryptography"
    return None


#: CNSA 2.0 (NSA, for National Security Systems).
CNSA2 = Policy(
    name="CNSA 2.0",
    description=(
        "NSA Commercial National Security Algorithm Suite 2.0 allowed set: "
        "AES-256, SHA-384/SHA-512, ML-KEM-1024, ML-DSA-87, and LMS/XMSS "
        "for firmware signing"
    ),
    allowed=frozenset({"AES-256", "SHA-384", "SHA-512", "ML-KEM", "ML-DSA", "LMS", "XMSS"}),
    parameters=_cnsa2_parameters,
    caveat=(
        "Parameter sets are checked where the source names them (ML-KEM-1024, "
        "ML-DSA-87); the rest and correct usage are not verifiable statically. "
        "An empty violation list is not a compliance certificate."
    ),
)

#: CNSA 1.0: the pre-quantum NSA suite. Not quantum-safe by construction, so an
#: all-CNSA-1.0 codebase still carries harvest-now-decrypt-later exposure.
CNSA1 = Policy(
    name="CNSA 1.0",
    description=(
        "NSA Commercial National Security Algorithm Suite 1.0 (pre-quantum): "
        "AES-256, SHA-384, ECDH/ECDSA at P-384, RSA-3072, DH-3072"
    ),
    allowed=frozenset({"AES-256", "SHA-384", "ECDH", "ECDSA", "RSA", "DH"}),
    parameters=_cnsa1_parameters,
    caveat=(
        "CNSA 1.0 is pre-quantum: compliance here does NOT mean quantum-safe "
        "(the suite's ECC/RSA are Shor-broken, see the severity findings). "
        "Curves and key sizes are checked where the source names them."
    ),
)

#: FIPS 140 approved algorithms (illustrative, not exhaustive).
FIPS140 = Policy(
    name="FIPS 140 (approved algorithms)",
    description=(
        "Illustrative FIPS 140 approved-algorithm allowlist: AES (128/192/256), "
        "SHA-2/SHA-3 families, HMAC/CMAC, RSA/ECDSA/EdDSA, DH/ECDH on NIST curves, "
        "ML-KEM/ML-DSA/SLH-DSA, LMS/XMSS, and hybrids containing ML-KEM. "
        "Excludes MD5, SHA-1, DES, RC4, 3DES, DSA, Blowfish, RC2, ChaCha20."
    ),
    allowed=frozenset(
        {
            "AES",
            "AES-128",
            "AES-192",
            "AES-256",
            "SHA-224",
            "SHA-256",
            "SHA-384",
            "SHA-512",
            "SHA-3",
            "HMAC",
            "CMAC",
            "RSA",
            "ECDSA",
            "EDDSA",
            "DH",
            "ECDH",
            "ML-KEM",
            "ML-DSA",
            "SLH-DSA",
            "LMS",
            "XMSS",
            "X25519MLKEM768",
            "SecP256r1MLKEM768",
            "SecP384r1MLKEM1024",
        }
    ),
    parameters=_fips_parameters,
    caveat=(
        "Illustrative allowlist of approved *algorithms* only. It is not a FIPS "
        "140 validation, which requires a certified module, approved modes, and "
        "correct usage that static analysis cannot verify. Approved algorithms "
        "like RSA/ECDSA are still Shor-broken (see severity findings). Decrypting old "
        "3DES data and verifying old DSA signatures remain allowed; accept those uses "
        "in pqsift.toml."
    ),
    families=_DEFAULT_POLICY_FAMILIES | {Family.MAC},
)

#: Post-quantum key establishment: the part of the migration with the earliest
#: deadlines, because recorded traffic can be decrypted later.
PQC_KEX = Policy(
    name="post-quantum key establishment",
    description=(
        "No quantum-vulnerable key exchange, key transport or public-key encryption "
        "(RSA, DH, ECDH, X25519 alone). ML-KEM and hybrids such as X25519MLKEM768 pass; "
        "signatures are out of scope"
    ),
    allowed=frozenset(),
    rule=_quantum_vulnerable_kex,
    caveat=(
        "Covers key establishment visible in source and configuration. Groups that a "
        "TLS library negotiates by default are not visible to a static scan."
    ),
)

POLICIES: dict[str, Policy] = {
    "cnsa2": CNSA2,
    "cnsa1": CNSA1,
    "fips140": FIPS140,
    "pqc-kex": PQC_KEX,
}
