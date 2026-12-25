"""An example of cryptography that needs replacing."""

import hashlib

from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


def new_signing_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=1024)


def new_exchange_key():
    return ec.generate_private_key(ec.SECP256R1())


def store_password(password: str) -> str:
    return hashlib.md5(password.encode()).hexdigest()


def encrypt(key: bytes, data: bytes) -> bytes:
    encryptor = Cipher(algorithms.TripleDES(key), modes.ECB()).encryptor()
    return encryptor.update(data) + encryptor.finalize()
