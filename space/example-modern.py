"""An example of cryptography that needs no change."""

import hashlib
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def encrypt(data: bytes) -> tuple[bytes, bytes, bytes]:
    key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)
    return key, nonce, AESGCM(key).encrypt(nonce, data, None)


def checksum(data: bytes) -> str:
    return hashlib.sha3_256(data).hexdigest()
