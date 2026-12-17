"""What to change, per migration step and technology.

Each entry is a short, concrete example for the platform that the finding came
from. Examples show the replacement API, not a drop-in patch: protocols and
stored data need a plan of their own.
"""

from __future__ import annotations

from pqsift.core.models import ClassicalStatus, Family, Finding, Priority, QuantumStatus
from pqsift.rules.algorithms import lookup

#: step -> (title, why it comes in this order)
STEPS: dict[str, tuple[str, str]] = {
    "broken": (
        "Replace cryptography that is unsafe today",
        "These count as broken today, with or without a quantum computer.",
    ),
    "key-establishment": (
        "Move key establishment to ML-KEM, starting with hybrids",
        "Traffic recorded today can be decrypted later, so this has the earliest deadlines.",
    ),
    "signatures": (
        "Move signatures to ML-DSA or SLH-DSA",
        "Forgery needs a working quantum computer, so this follows key establishment. Start "
        "early with keys that live long: roots, firmware and code signing.",
    ),
    "hardening": (
        "Retire deprecated choices",
        "Not urgent, and usually cheap to fix while touching the same code.",
    ),
}

_EXAMPLES: dict[tuple[str, str], str] = {
    ("key-establishment", "python"): (
        "from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey\n"
        "private_key = MLKEM768PrivateKey.generate()\n"
        "shared_secret, ciphertext = private_key.public_key().encapsulate()"
    ),
    ("key-establishment", "go"): (
        "// TLS: Go 1.24+ offers X25519MLKEM768 unless CurvePreferences overrides it.\n"
        'dk, err := mlkem.GenerateKey768() // import "crypto/mlkem"\n'
        "sharedKey, ciphertext := dk.EncapsulationKey().Encapsulate()"
    ),
    ("key-establishment", "java"): (
        "// JDK 24+ (JEP 496)\n"
        'KeyPair kp = KeyPairGenerator.getInstance("ML-KEM-768").generateKeyPair();\n'
        'KEM.Encapsulated e = KEM.getInstance("ML-KEM")\n'
        "    .newEncapsulator(kp.getPublic()).encapsulate();"
    ),
    ("key-establishment", "csharp"): (
        "// .NET 10+\nusing MLKem key = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);\n"
        "key.Encapsulate(out byte[] ciphertext, out byte[] sharedSecret);"
    ),
    ("key-establishment", "c_cpp"): (
        "/* OpenSSL 3.5+ */\n"
        'EVP_PKEY *key = EVP_PKEY_Q_keygen(NULL, NULL, "ML-KEM-768");\n'
        'SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768:X25519");'
    ),
    ("key-establishment", "infra"): (
        "# nginx with OpenSSL 3.5+\nssl_protocols TLSv1.3;\n"
        "ssl_ecdh_curve X25519MLKEM768:X25519;\n"
        "# OpenSSH 9.9+\nKexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512"
    ),
    ("signatures", "python"): (
        "from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey\n"
        "private_key = MLDSA65PrivateKey.generate()\n"
        "signature = private_key.sign(message)"
    ),
    ("signatures", "java"): (
        "// JDK 24+ (JEP 497)\n"
        'KeyPair kp = KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair();\n'
        'Signature s = Signature.getInstance("ML-DSA");'
    ),
    ("signatures", "csharp"): (
        "// .NET 10+\nusing MLDsa key = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);\n"
        "byte[] signature = key.SignData(message);"
    ),
    ("signatures", "c_cpp"): (
        '/* OpenSSL 3.5+ */\nEVP_PKEY *key = EVP_PKEY_Q_keygen(NULL, NULL, "ML-DSA-65");'
    ),
    ("broken", "python"): "hashlib.sha256(data)  # AESGCM(key) for encryption",
    ("broken", "go"): "sum := sha256.Sum256(data) // cipher.NewGCM(block) for encryption",
    ("broken", "java"): (
        'MessageDigest.getInstance("SHA-256");\nCipher.getInstance("AES/GCM/NoPadding");'
    ),
    ("broken", "javascript"): (
        "crypto.createHash('sha256');\ncrypto.createCipheriv('aes-256-gcm', key, iv);"
    ),
    ("broken", "csharp"): "SHA256.HashData(data); // new AesGcm(key, 16) for encryption",
    ("broken", "c_cpp"): "EVP_sha256(); /* EVP_aes_256_gcm() for encryption */",
    ("broken", "infra"): "ssl_protocols TLSv1.2 TLSv1.3;\nopenssl req -newkey rsa:3072 -sha256 ...",
}
_SAME_AS = {"config": "infra"}


def step_for(finding: Finding) -> str | None:
    """Which migration step a finding belongs to; None when nothing is to be done."""
    assessment = finding.assessment
    if assessment.classical_status in (
        ClassicalStatus.BROKEN,
        ClassicalStatus.BROKEN_USAGE,
        ClassicalStatus.WEAK_PARAMETERS,
    ):
        return "broken" if assessment.priority.value == "P0" else "hardening"
    if assessment.quantum_status == QuantumStatus.BROKEN:
        return "key-establishment" if assessment.hndl_relevant else "signatures"
    return "hardening" if assessment.priority.value in ("P2", "P3") else None


def example_for(step: str, detector: str) -> str | None:
    """A code or configuration example for this step on the finding's platform."""
    return _EXAMPLES.get((step, _SAME_AS.get(detector, detector)))


def subject_of(finding: Finding) -> str:
    """What needs changing: the algorithm, or only its mode (AES is fine, AES in ECB mode is not)."""
    asset = finding.asset
    if asset.mode in ("ECB", "CBC") and finding.assessment.priority != Priority.NONE:
        return f"{asset.algorithm} in {asset.mode} mode"
    if asset.password_use:
        return f"{asset.algorithm} on a password"
    return asset.algorithm


def replacement_for(finding: Finding) -> str | None:
    """Migration target, adjusted to how the algorithm is used; None if nothing to do."""
    asset = finding.asset
    if asset.password_use:
        return "Argon2id, scrypt or bcrypt for stored passwords"
    if finding.assessment.classical_status == ClassicalStatus.WEAK_PARAMETERS:
        larger = "P-256 or larger" if asset.curve else "3072 bits"
        target = _quantum_safe(finding)
        return f"{larger} today, then {target}" if target else f"{larger} today"
    if finding.assessment.classical_status == ClassicalStatus.BROKEN_USAGE:
        return "AES-256-GCM or ChaCha20-Poly1305"
    if finding.assessment.classical_status == ClassicalStatus.WEAK_USAGE:
        return "an authenticated mode such as GCM"
    return _quantum_safe(finding)


def _quantum_safe(finding: Finding) -> str | None:
    asset = finding.asset
    info = lookup(asset.algorithm)
    if asset.usage_family == Family.SIGNATURE and info is not None:
        if info.quantum_status == QuantumStatus.BROKEN:
            return "ML-DSA (FIPS 204) or SLH-DSA (FIPS 205)"
    return finding.assessment.pqc_replacement
