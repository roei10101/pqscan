"""Token signing helpers for the legacy service (demonstration only)."""

import hashlib

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa


def new_signing_key():
    return ec.generate_private_key(ec.SECP256R1())


def sign(key, payload: bytes) -> bytes:
    return key.sign(payload, ec.ECDSA(hashes.SHA256()))


def wrap_session_key(public_key, session_key: bytes) -> bytes:
    return public_key.encrypt(
        session_key,
        padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
    )


def cache_key(body: bytes) -> str:
    # Not a security use: pqscan skips this call.
    return hashlib.md5(body, usedforsecurity=False).hexdigest()
