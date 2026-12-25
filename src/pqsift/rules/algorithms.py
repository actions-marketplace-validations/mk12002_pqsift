"""The cryptographic knowledge base.

This table encodes pqsift's entire cryptographic judgment. Every entry is a
well-established cryptographic fact (e.g. Shor's algorithm breaks RSA/ECC;
MD5 and SHA-1 are collision-broken). Symmetric judgments follow NIST's
post-quantum guidance: AES-128 and SHA-256 are not being retired. Standards are
referenced by name only (NIST FIPS 203/204/205); no CVE numbers, CVSS scores, or statistics appear here
because none can be grounded from static rules.

Consistency invariant (tested): an entry that is quantum-SAFE *and*
classically SECURE is already a migration target and must not carry a
``pqc_replacement``.

Canonical naming: uppercase canonical names ("RSA", "AES-128", "SHA-256",
"ML-KEM"). ``lookup()`` normalizes case/separators and resolves the synonym
map, so detectors may pass raw strings like ``"aes_128"`` or ``"prime256v1"``.
"""

from __future__ import annotations

from dataclasses import dataclass

from pqsift.core.models import ClassicalStatus, Family, QuantumStatus


@dataclass(frozen=True)
class AlgorithmInfo:
    """Static facts about one canonical algorithm."""

    name: str
    family: Family
    quantum_status: QuantumStatus
    classical_status: ClassicalStatus
    pqc_replacement: str | None
    notes: str


#: any other name passed to a post-quantum library (its name is the parameter set)
PQ_CANDIDATE = "PQC-CANDIDATE"


def _e(
    name: str,
    family: Family,
    quantum: QuantumStatus,
    classical: ClassicalStatus,
    replacement: str | None,
    notes: str,
) -> tuple[str, AlgorithmInfo]:
    return name, AlgorithmInfo(name, family, quantum, classical, replacement, notes)


_Q = QuantumStatus
_C = ClassicalStatus
_F = Family

#: canonical name -> AlgorithmInfo. Rationale is carried in each entry's notes.
ALGORITHMS: dict[str, AlgorithmInfo] = dict(
    [
        # ------------------------------------------------------------------
        # Asymmetric encryption / key exchange / signatures: broken by Shor.
        # ------------------------------------------------------------------
        _e(
            "RSA",
            _F.ASYMMETRIC_CIPHER,
            _Q.BROKEN,
            _C.SECURE,
            "ML-KEM (FIPS 203) for encryption/key transport; ML-DSA (FIPS 204) for signatures",
            "Integer factorization is broken by Shor's algorithm on a cryptographically "
            "relevant quantum computer. Classically secure at >=2048 bits today.",
        ),
        _e(
            "DH",
            _F.KEY_EXCHANGE,
            _Q.BROKEN,
            _C.SECURE,
            "ML-KEM (FIPS 203)",
            "Finite-field discrete log is broken by Shor's algorithm. Key agreements "
            "captured today are decryptable once such a machine exists (HNDL).",
        ),
        _e(
            "ECDH",
            _F.KEY_EXCHANGE,
            _Q.BROKEN,
            _C.SECURE,
            "ML-KEM (FIPS 203)",
            "Elliptic-curve discrete log is broken by Shor's algorithm; applies to all "
            "curves including X25519/X448.",
        ),
        _e(
            "ECDSA",
            _F.SIGNATURE,
            _Q.BROKEN,
            _C.SECURE,
            "ML-DSA (FIPS 204) or SLH-DSA (FIPS 205)",
            "Elliptic-curve discrete log is broken by Shor's algorithm; applies to all "
            "NIST and non-NIST curves.",
        ),
        _e(
            "EDDSA",
            _F.SIGNATURE,
            _Q.BROKEN,
            _C.SECURE,
            "ML-DSA (FIPS 204) or SLH-DSA (FIPS 205)",
            "Edwards-curve signatures (Ed25519/Ed448) rest on elliptic-curve discrete "
            "log, broken by Shor's algorithm.",
        ),
        _e(
            "DSA",
            _F.SIGNATURE,
            _Q.BROKEN,
            _C.DEPRECATED,
            "ML-DSA (FIPS 204)",
            "Finite-field discrete log, broken by Shor's algorithm; deprecated for new "
            "use classically as well.",
        ),
        _e(
            "ELGAMAL",
            _F.ASYMMETRIC_CIPHER,
            _Q.BROKEN,
            _C.DEPRECATED,
            "ML-KEM (FIPS 203)",
            "Discrete-log encryption, broken by Shor's algorithm; rarely appropriate "
            "for new designs classically.",
        ),
        # ------------------------------------------------------------------
        # Post-quantum standards: the migration targets.
        # ------------------------------------------------------------------
        _e(
            "ML-KEM",
            _F.KEY_EXCHANGE,
            _Q.SAFE,
            _C.SECURE,
            None,
            "Module-lattice KEM standardized as NIST FIPS 203 (from CRYSTALS-Kyber). "
            "The primary post-quantum key-establishment target.",
        ),
        _e(
            "ML-DSA",
            _F.SIGNATURE,
            _Q.SAFE,
            _C.SECURE,
            None,
            "Module-lattice signature standardized as NIST FIPS 204 (from "
            "CRYSTALS-Dilithium). The primary post-quantum signature target.",
        ),
        _e(
            "SLH-DSA",
            _F.SIGNATURE,
            _Q.SAFE,
            _C.SECURE,
            None,
            "Stateless hash-based signature standardized as NIST FIPS 205 (from "
            "SPHINCS+). Conservative post-quantum signature choice.",
        ),
        _e(
            "FALCON",
            _F.SIGNATURE,
            _Q.SAFE,
            _C.SECURE,
            None,
            "NTRU-lattice signature selected by NIST; standardization (as FN-DSA) is "
            "still in progress, noted as such.",
        ),
        # ------------------------------------------------------------------
        # Hybrid key establishment: classical + post-quantum, safe if either holds.
        # ------------------------------------------------------------------
        _e(
            "X25519MLKEM768",
            _F.KEY_EXCHANGE,
            _Q.SAFE,
            _C.SECURE,
            None,
            "Hybrid X25519 + ML-KEM-768 key establishment, the common TLS 1.3 post-quantum group.",
        ),
        _e(
            "SecP256r1MLKEM768",
            _F.KEY_EXCHANGE,
            _Q.SAFE,
            _C.SECURE,
            None,
            "Hybrid P-256 + ML-KEM-768 key establishment.",
        ),
        _e(
            "SecP384r1MLKEM1024",
            _F.KEY_EXCHANGE,
            _Q.SAFE,
            _C.SECURE,
            None,
            "Hybrid P-384 + ML-KEM-1024 key establishment; its ML-KEM half is the CNSA 2.0 parameter set.",
        ),
        _e(
            "sntrup761x25519",
            _F.KEY_EXCHANGE,
            _Q.SAFE,
            _C.SECURE,
            None,
            "Hybrid Streamlined NTRU Prime + X25519 used by OpenSSH. Quantum-resistant but not a NIST standard.",
        ),
        _e(
            "LMS",
            _F.SIGNATURE,
            _Q.SAFE,
            _C.SECURE,
            None,
            "Stateful hash-based signature (NIST SP 800-208), used for firmware signing. Reusing state breaks it.",
        ),
        _e(
            "XMSS",
            _F.SIGNATURE,
            _Q.SAFE,
            _C.SECURE,
            None,
            "Stateful hash-based signature (NIST SP 800-208), used for firmware signing. Reusing state breaks it.",
        ),
        _e(
            "QKD",
            _F.KEY_EXCHANGE,
            _Q.NA,
            _C.UNKNOWN,
            None,
            "Quantum key distribution interface. It delivers keys over dedicated hardware and is "
            "not a NIST-approved post-quantum KEM, so it does not by itself meet a post-quantum "
            "key-establishment requirement; pair it with ML-KEM.",
        ),
        # ------------------------------------------------------------------
        # Post-quantum candidates that were broken with ordinary computers.
        # ------------------------------------------------------------------
        _e(
            "SIKE",
            _F.KEY_EXCHANGE,
            _Q.BROKEN,
            _C.BROKEN,
            "ML-KEM (FIPS 203)",
            "SIKE and SIDH were broken in 2022: an ordinary computer recovers the key in about an "
            "hour or less. The authors withdrew them.",
        ),
        _e(
            "RAINBOW",
            _F.SIGNATURE,
            _Q.BROKEN,
            _C.BROKEN,
            "ML-DSA (FIPS 204) or SLH-DSA (FIPS 205)",
            "Rainbow was broken in 2022: a laptop recovers the smallest parameter set's key in a "
            "weekend.",
        ),
        _e(
            "GEMSS",
            _F.SIGNATURE,
            _Q.BROKEN,
            _C.BROKEN,
            "ML-DSA (FIPS 204) or SLH-DSA (FIPS 205)",
            "GeMSS lost its claimed security to a key-recovery attack in 2021 and was dropped by NIST.",
        ),
        _e(
            PQ_CANDIDATE,
            _F.KEY_EXCHANGE,
            _Q.NA,
            _C.UNKNOWN,
            "ML-KEM (FIPS 203) or ML-DSA (FIPS 204)",
            "a post-quantum name that is not a finished NIST standard. It may be sound, changed or "
            "broken since: confirm its status, and prefer a standardized algorithm.",
        ),
        _e(
            "HQC",
            _F.KEY_EXCHANGE,
            _Q.SAFE,
            _C.SECURE,
            None,
            "Code-based KEM selected by NIST as a backup to ML-KEM; standardization in progress.",
        ),
        _e(
            "FRODOKEM",
            _F.KEY_EXCHANGE,
            _Q.SAFE,
            _C.SECURE,
            None,
            "Conservative unstructured-lattice KEM; not a NIST standard.",
        ),
        _e(
            "CLASSIC-MCELIECE",
            _F.KEY_EXCHANGE,
            _Q.SAFE,
            _C.SECURE,
            None,
            "Code-based KEM with very large public keys; not a NIST standard.",
        ),
        # ------------------------------------------------------------------
        # Regional and legacy primitives.
        # ------------------------------------------------------------------
        _e(
            "CAMELLIA",
            _F.SYMMETRIC_CIPHER,
            _Q.SAFE,
            _C.SECURE,
            None,
            "128-bit block cipher with a security margin comparable to AES.",
        ),
        _e(
            "ARIA",
            _F.SYMMETRIC_CIPHER,
            _Q.SAFE,
            _C.SECURE,
            None,
            "Korean standard 128-bit block cipher.",
        ),
        _e(
            "SM4",
            _F.SYMMETRIC_CIPHER,
            _Q.SAFE,
            _C.SECURE,
            None,
            "Chinese standard 128-bit block cipher.",
        ),
        _e(
            "SM3",
            _F.HASH,
            _Q.SAFE,
            _C.SECURE,
            None,
            "Chinese standard 256-bit hash.",
        ),
        _e(
            "SM2",
            _F.SIGNATURE,
            _Q.BROKEN,
            _C.SECURE,
            "ML-DSA (FIPS 204) or SLH-DSA (FIPS 205)",
            "Elliptic-curve scheme; elliptic-curve discrete log is broken by Shor's algorithm.",
        ),
        _e(
            "TEA",
            _F.SYMMETRIC_CIPHER,
            _Q.WEAKENED,
            _C.DEPRECATED,
            "AES-256",
            "Tiny Encryption Algorithm and XTEA: 64-bit block, with known related-key attacks.",
        ),
        _e(
            "IDEA",
            _F.SYMMETRIC_CIPHER,
            _Q.WEAKENED,
            _C.DEPRECATED,
            "AES-256",
            "Legacy 64-bit block cipher.",
        ),
        _e(
            "CAST5",
            _F.SYMMETRIC_CIPHER,
            _Q.WEAKENED,
            _C.DEPRECATED,
            "AES-256",
            "Legacy 64-bit block cipher.",
        ),
        _e(
            "SEED",
            _F.SYMMETRIC_CIPHER,
            _Q.WEAKENED,
            _C.DEPRECATED,
            "AES-256",
            "Legacy Korean block cipher, superseded by ARIA and AES.",
        ),
        _e(
            "MD2",
            _F.HASH,
            _Q.NA,
            _C.BROKEN,
            "SHA-256 or stronger",
            "Obsolete and broken.",
        ),
        _e(
            "MD4",
            _F.HASH,
            _Q.NA,
            _C.BROKEN,
            "SHA-256 or stronger",
            "Collisions are trivial to compute.",
        ),
        _e(
            "RIPEMD-160",
            _F.HASH,
            _Q.NA,
            _C.DEPRECATED,
            "SHA-256 or stronger",
            "160-bit output gives only 80-bit collision resistance.",
        ),
        _e(
            "SHA-224",
            _F.HASH,
            _Q.SAFE,
            _C.DEPRECATED,
            "SHA-256 or stronger",
            "112-bit collision strength; NIST is retiring 112-bit symmetric strengths in 2030.",
        ),
        _e(
            "HKDF",
            _F.KDF,
            _Q.SAFE,
            _C.SECURE,
            None,
            "HMAC-based key derivation; sound with SHA-256 or stronger.",
        ),
        _e(
            "CMAC",
            _F.MAC,
            _Q.SAFE,
            _C.SECURE,
            None,
            "Block-cipher MAC; sound with AES.",
        ),
        _e(
            "POLY1305",
            _F.MAC,
            _Q.SAFE,
            _C.SECURE,
            None,
            "One-time authenticator, normally paired with ChaCha20.",
        ),
        # ------------------------------------------------------------------
        # Symmetric ciphers. Grover's algorithm is not a practical threat to AES;
        # the weak entries here are weak for classical reasons.
        # ------------------------------------------------------------------
        _e(
            "AES-256",
            _F.SYMMETRIC_CIPHER,
            _Q.SAFE,
            _C.SECURE,
            None,
            "256-bit keys retain ~128-bit effective strength under Grover's algorithm; "
            "considered quantum-resistant.",
        ),
        _e(
            "AES-192",
            _F.SYMMETRIC_CIPHER,
            _Q.SAFE,
            _C.SECURE,
            None,
            "NIST security category 3. No practical quantum attack; Grover's algorithm parallelizes too poorly to threaten it. CNSA 2.0 still requires AES-256.",
        ),
        _e(
            "AES-128",
            _F.SYMMETRIC_CIPHER,
            _Q.SAFE,
            _C.SECURE,
            None,
            "NIST security category 1. NIST does not plan to retire AES-128 over quantum risk: Grover's algorithm parallelizes poorly. CNSA 2.0 still requires AES-256 (see --policy cnsa2).",
        ),
        _e(
            "AES",
            _F.SYMMETRIC_CIPHER,
            _Q.SAFE,
            _C.SECURE,
            None,
            "AES with key size not determined from the call site. Every AES key size is acceptable under NIST's post-quantum guidance; CNSA 2.0 requires 256 bits.",
        ),
        _e(
            "CHACHA20",
            _F.SYMMETRIC_CIPHER,
            _Q.SAFE,
            _C.SECURE,
            None,
            "256-bit stream cipher (usually as ChaCha20-Poly1305 AEAD); retains "
            "adequate margin under Grover's algorithm.",
        ),
        _e(
            "3DES",
            _F.SYMMETRIC_CIPHER,
            _Q.WEAKENED,
            _C.DEPRECATED,
            "AES-256",
            "Deprecated classically (64-bit blocks, Sweet32-style collision exposure, "
            "withdrawn by NIST for new use); replace with AES-256.",
        ),
        _e(
            "DES",
            _F.SYMMETRIC_CIPHER,
            _Q.WEAKENED,
            _C.BROKEN,
            "AES-256",
            "56-bit key is exhaustively searchable with classical hardware; broken "
            "today independent of quantum computing.",
        ),
        _e(
            "RC4",
            _F.SYMMETRIC_CIPHER,
            _Q.NA,
            _C.BROKEN,
            "AES-256 (GCM) or ChaCha20-Poly1305",
            "Keystream biases make RC4 exploitable in practice; prohibited in TLS. "
            "Broken today independent of quantum computing.",
        ),
        _e(
            "RC2",
            _F.SYMMETRIC_CIPHER,
            _Q.WEAKENED,
            _C.DEPRECATED,
            "AES-256",
            "Legacy 64-bit-block cipher with known related-key attacks; deprecated for new use.",
        ),
        _e(
            "BLOWFISH",
            _F.SYMMETRIC_CIPHER,
            _Q.WEAKENED,
            _C.DEPRECATED,
            "AES-256",
            "64-bit block size makes long sessions collision-prone (Sweet32-style); "
            "its own author recommends successors.",
        ),
        # ------------------------------------------------------------------
        # Hashes: collisions break MD5/SHA-1 today; Grover halves preimage margin.
        # ------------------------------------------------------------------
        _e(
            "MD5",
            _F.HASH,
            _Q.NA,
            _C.BROKEN,
            "SHA-256 or stronger (SHA-384/SHA-3 preferred long-term)",
            "Practical collision attacks exist; unfit for any security purpose today.",
        ),
        _e(
            "SHA-1",
            _F.HASH,
            _Q.NA,
            _C.BROKEN,
            "SHA-256 or stronger (SHA-384/SHA-3 preferred long-term)",
            "Practical collision attacks demonstrated (chosen-prefix collisions); "
            "retired by NIST for security use.",
        ),
        _e(
            "SHA-256",
            _F.HASH,
            _Q.SAFE,
            _C.SECURE,
            None,
            "Not expected to be retired in the post-quantum transition (NIST IR 8547). CNSA 2.0 requires SHA-384 or SHA-512 (see --policy cnsa2).",
        ),
        _e(
            "SHA-384",
            _F.HASH,
            _Q.SAFE,
            _C.SECURE,
            None,
            "Retains >=192-bit preimage margin under Grover's algorithm; a preferred "
            "post-quantum hash size.",
        ),
        _e(
            "SHA-512",
            _F.HASH,
            _Q.SAFE,
            _C.SECURE,
            None,
            "Retains >=256-bit preimage margin under Grover's algorithm.",
        ),
        _e(
            "SHA-3",
            _F.HASH,
            _Q.SAFE,
            _C.SECURE,
            None,
            "Keccak-based FIPS 202 family (SHA3-256/384/512, SHAKE); no known "
            "classical weaknesses and adequate quantum margins at >=256-bit output.",
        ),
        _e(
            "BLAKE2",
            _F.HASH,
            _Q.SAFE,
            _C.SECURE,
            None,
            "Modern hash with no known practical attacks; 256/512-bit outputs give "
            "adequate quantum margins.",
        ),
        _e(
            "BLAKE3",
            _F.HASH,
            _Q.SAFE,
            _C.SECURE,
            None,
            "Modern tree hash with no known practical attacks; 256-bit default output.",
        ),
        # ------------------------------------------------------------------
        # Protocol versions (flagged by the config and language detectors).
        # ------------------------------------------------------------------
        _e(
            "SSL-2.0",
            _F.PROTOCOL,
            _Q.NA,
            _C.BROKEN,
            "TLS 1.2 or newer (prefer TLS 1.3)",
            "Fundamentally broken handshake and integrity protection (DROWN class); prohibited.",
        ),
        _e(
            "SSL-3.0",
            _F.PROTOCOL,
            _Q.NA,
            _C.BROKEN,
            "TLS 1.2 or newer (prefer TLS 1.3)",
            "Broken by practical padding-oracle attacks (POODLE class); prohibited.",
        ),
        _e(
            "TLS-1.0",
            _F.PROTOCOL,
            _Q.NA,
            _C.DEPRECATED,
            "TLS 1.2 or newer (prefer TLS 1.3)",
            "Formally deprecated (RFC 8996); lacks modern AEAD cipher suites.",
        ),
        _e(
            "TLS-1.1",
            _F.PROTOCOL,
            _Q.NA,
            _C.DEPRECATED,
            "TLS 1.2 or newer (prefer TLS 1.3)",
            "Formally deprecated (RFC 8996); lacks modern AEAD cipher suites.",
        ),
        _e(
            "TLS-1.2",
            _F.PROTOCOL,
            _Q.NA,
            _C.SECURE,
            None,
            "Acceptable when configured with AEAD suites; quantum exposure comes from "
            "the negotiated key exchange, which is inventoried separately.",
        ),
        _e(
            "TLS-1.3",
            _F.PROTOCOL,
            _Q.NA,
            _C.SECURE,
            None,
            "Current TLS version; hybrid post-quantum key-exchange deployments build on it.",
        ),
        # ------------------------------------------------------------------
        # KDFs / password hashing / MAC.
        # ------------------------------------------------------------------
        _e(
            "ARGON2",
            _F.KDF,
            _Q.SAFE,
            _C.SECURE,
            None,
            "Memory-hard password hash (Password Hashing Competition winner); the "
            "recommended choice for new password storage.",
        ),
        _e(
            "SCRYPT",
            _F.KDF,
            _Q.SAFE,
            _C.SECURE,
            None,
            "Memory-hard KDF; sound with adequate cost parameters.",
        ),
        _e(
            "BCRYPT",
            _F.KDF,
            _Q.SAFE,
            _C.SECURE,
            None,
            "Sound with adequate cost factor; note the 72-byte input limit.",
        ),
        _e(
            "PBKDF2",
            _F.KDF,
            _Q.SAFE,
            _C.SECURE,
            None,
            "NIST-approved (SP 800-132). Not memory-hard, so it needs a high iteration count; prefer Argon2id for new password storage.",
        ),
        _e(
            "HMAC",
            _F.MAC,
            _Q.SAFE,
            _C.SECURE,
            None,
            "Security rests on the underlying hash's PRF property, which survives "
            "known quantum attacks with adequate key/output sizes. Pair with SHA-256+.",
        ),
    ]
)

#: raw synonym -> canonical name. Keys are stored normalized (see _normalize).
SYNONYMS: dict[str, str] = {
    # RSA and its paddings / OID-ish names
    "rsaencryption": "RSA",
    "pkcs1": "RSA",
    "rsa-oaep": "RSA",
    "rsa-oaep-256": "RSA",
    "rsaes-oaep": "RSA",
    "rsa-pss": "RSA",
    "rsassa-pss": "RSA",
    "rsa-pkcs1-v1-5": "RSA",
    # Diffie-Hellman
    "diffie-hellman": "DH",
    "diffiehellman": "DH",
    "dhe": "DH",
    "ffdhe": "DH",
    "x9-42": "DH",
    # ECDH and Montgomery-curve agreement
    "ecdhe": "ECDH",
    "x25519": "ECDH",
    "x448": "ECDH",
    "edh": "DH",
    "diffie-hellman-group-exchange": "DH",
    "curve25519": "ECDH",
    "ecmqv": "ECDH",
    # ECDSA and named curves (a curve name in a keygen/sign context implies ECC)
    "ec": "ECDSA",
    "ecc": "ECDSA",
    "secp192r1": "ECDSA",
    "secp224r1": "ECDSA",
    "secp256r1": "ECDSA",
    "prime256v1": "ECDSA",
    "secp384r1": "ECDSA",
    "secp521r1": "ECDSA",
    "secp256k1": "ECDSA",
    "p-256": "ECDSA",
    "p-384": "ECDSA",
    "p-521": "ECDSA",
    "nistp256": "ECDSA",
    "nistp384": "ECDSA",
    "nistp521": "ECDSA",
    "brainpoolp256r1": "ECDSA",
    "brainpoolp384r1": "ECDSA",
    "brainpoolp512r1": "ECDSA",
    # EdDSA
    "ed25519": "EDDSA",
    "ed448": "EDDSA",
    # ElGamal
    "elgamal": "ELGAMAL",
    # PQC names
    "kyber": "ML-KEM",
    "kyber512": "ML-KEM",
    "kyber768": "ML-KEM",
    "kyber1024": "ML-KEM",
    "ml-kem-512": "ML-KEM",
    "ml-kem-768": "ML-KEM",
    "ml-kem-1024": "ML-KEM",
    "crystals-kyber": "ML-KEM",
    "dilithium": "ML-DSA",
    "dilithium2": "ML-DSA",
    "dilithium3": "ML-DSA",
    "dilithium5": "ML-DSA",
    "crystals-dilithium": "ML-DSA",
    "ml-dsa-44": "ML-DSA",
    "ml-dsa-65": "ML-DSA",
    "ml-dsa-87": "ML-DSA",
    "sphincs+": "SLH-DSA",
    "sphincs": "SLH-DSA",
    "sphincsplus": "SLH-DSA",
    "fn-dsa": "FALCON",
    "falcon512": "FALCON",
    "falcon1024": "FALCON",
    # AES
    "rijndael": "AES",
    "aes128": "AES-128",
    "aes192": "AES-192",
    "aes256": "AES-256",
    # ChaCha
    "chacha20-poly1305": "CHACHA20",
    "xchacha20": "CHACHA20",
    "xchacha20-poly1305": "CHACHA20",
    "chacha": "CHACHA20",
    # 3DES / DES
    "tripledes": "3DES",
    "triple-des": "3DES",
    "desede": "3DES",
    "des3": "3DES",
    "des-ede": "3DES",
    "des-ede3": "3DES",
    "tdea": "3DES",
    # RC4
    "arc4": "RC4",
    "arcfour": "RC4",
    "rc4-40": "RC4",
    # Regional / legacy
    "camellia128": "CAMELLIA",
    "camellia192": "CAMELLIA",
    "camellia256": "CAMELLIA",
    "cast": "CAST5",
    "cast-128": "CAST5",
    "ripemd": "RIPEMD-160",
    "ripemd160": "RIPEMD-160",
    "rmd160": "RIPEMD-160",
    "sha224": "SHA-224",
    "sha2-224": "SHA-224",
    "hss": "LMS",
    "sidh": "SIKE",
    "lms-hss": "LMS",
    "xmssmt": "XMSS",
    "frodo": "FRODOKEM",
    "mceliece": "CLASSIC-MCELIECE",
    # Blowfish
    "bf": "BLOWFISH",
    # Hashes
    "md-5": "MD5",
    "sha1": "SHA-1",
    "sha": "SHA-1",  # bare "SHA" in JCA algorithm strings means SHA-1
    "sha256": "SHA-256",
    "sha2-256": "SHA-256",
    "sha384": "SHA-384",
    "sha2-384": "SHA-384",
    "sha512": "SHA-512",
    "sha2-512": "SHA-512",
    "sha3-224": "SHA-3",
    "sha3-256": "SHA-3",
    "sha3-384": "SHA-3",
    "sha3-512": "SHA-3",
    "shake": "SHA-3",
    "shake128": "SHA-3",
    "shake256": "SHA-3",
    "keccak": "SHA-3",
    "blake2b": "BLAKE2",
    "blake2s": "BLAKE2",
    # Protocol versions
    "sslv2": "SSL-2.0",
    "ssl2": "SSL-2.0",
    "sslv2.0": "SSL-2.0",
    "sslv3": "SSL-3.0",
    "ssl3": "SSL-3.0",
    "sslv3.0": "SSL-3.0",
    "tlsv1": "TLS-1.0",
    "tlsv10": "TLS-1.0",
    "tlsv1-0": "TLS-1.0",
    "tls1-0": "TLS-1.0",
    "tlsv11": "TLS-1.1",
    "tlsv1-1": "TLS-1.1",
    "tls1-1": "TLS-1.1",
    "tlsv12": "TLS-1.2",
    "tlsv1-2": "TLS-1.2",
    "tls1-2": "TLS-1.2",
    "tlsv13": "TLS-1.3",
    "tlsv1-3": "TLS-1.3",
    "tls1-3": "TLS-1.3",
    "tlsv1.0": "TLS-1.0",
    "tls1.0": "TLS-1.0",
    "tls10": "TLS-1.0",
    "tlsv1.1": "TLS-1.1",
    "tls1.1": "TLS-1.1",
    "tls11": "TLS-1.1",
    "tlsv1.2": "TLS-1.2",
    "tls1.2": "TLS-1.2",
    "tls12": "TLS-1.2",
    "tlsv1.3": "TLS-1.3",
    "tls1.3": "TLS-1.3",
    "tls13": "TLS-1.3",
    # KDFs
    "argon2id": "ARGON2",
    "argon2i": "ARGON2",
    "argon2d": "ARGON2",
    "pbkdf2hmac": "PBKDF2",
    "pbkdf2-hmac-sha256": "PBKDF2",
    "eddsa": "EDDSA",
}


def _normalize(name: str) -> str:
    """Normalize a raw algorithm string for lookup: lowercase, unify separators."""
    return name.strip().lower().replace("_", "-").replace(" ", "-")


_BY_NORMALIZED: dict[str, AlgorithmInfo] = {
    _normalize(canonical): info for canonical, info in ALGORITHMS.items()
}


def suite_info(name: str) -> AlgorithmInfo | None:
    """Assess an IANA TLS cipher-suite name from its components.

    Suites are composites, so they are judged by their weakest part rather
    than listed one by one. TLS 1.3 suites name no key exchange (the group
    is negotiated separately), so they carry no quantum verdict.
    """
    upper = name.upper().replace("-", "_")
    if not upper.startswith("TLS_"):
        return None
    if "_WITH_" not in upper:
        if not upper.startswith(("TLS_AES_", "TLS_CHACHA20_")):
            return None
        return AlgorithmInfo(
            upper,
            Family.PROTOCOL,
            QuantumStatus.NA,
            ClassicalStatus.SECURE,
            None,
            "TLS 1.3 suite; quantum exposure depends on the negotiated group.",
        )
    exchange, cipher = upper[4:].split("_WITH_", 1)
    target = "TLS 1.3 with the X25519MLKEM768 group"
    classical, why = ClassicalStatus.SECURE, "Forward-secret AEAD suite."
    if any(t in cipher for t in ("NULL", "RC4", "RC2", "DES40", "DES_CBC", "MD5")) or any(
        t in exchange for t in ("ANON", "EXPORT", "NULL")
    ):
        classical, why = ClassicalStatus.BROKEN, "Uses a broken cipher, hash or key exchange."
    elif "3DES" in cipher or "IDEA" in cipher or "SEED" in cipher:
        classical, why = ClassicalStatus.DEPRECATED, "Uses a deprecated 64-bit-era cipher."
    elif exchange in ("RSA", "PSK"):
        classical, why = ClassicalStatus.DEPRECATED, "Static key exchange: no forward secrecy."
    elif "_CBC_" in cipher:
        classical, why = ClassicalStatus.DEPRECATED, "CBC suite, prone to padding oracles."
    quantum = QuantumStatus.NA if exchange == "PSK" else QuantumStatus.BROKEN
    return AlgorithmInfo(upper, Family.PROTOCOL, quantum, classical, target, why)


def lookup(name: str) -> AlgorithmInfo | None:
    """Resolve a raw algorithm name (canonical or synonym) to its knowledge-base entry.

    Returns ``None`` for unknown names — callers must treat unknown as
    "inventory without judgment", never guess.
    """
    if not name:
        return None
    norm = _normalize(name)
    canonical = SYNONYMS.get(norm)
    if canonical is not None:
        return ALGORITHMS[canonical]
    return _BY_NORMALIZED.get(norm) or suite_info(name)


def all_canonical_names() -> list[str]:
    """All canonical algorithm names, sorted (for ``pqsift rules list``)."""
    return sorted(ALGORITHMS)
