"""Authentication-verifier hashing for zero-knowledge password mode.

The browser derives two independent values from the password:

1. an AES-256-GCM encryption key, which never leaves the browser;
2. a random-looking password verifier, which is sent to the server only to
   authorize one-time consumption.

The server stores only an Argon2id hash of that verifier. It never receives the
password or the AES key and cannot decrypt the stored payload.
"""

from __future__ import annotations

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError


_hasher = PasswordHasher()


def hash_verifier(verifier: str) -> str:
    """Hash a client-derived verifier with Argon2id before storing it."""

    return _hasher.hash(verifier)


def verify_verifier(stored_hash: str, submitted_verifier: str) -> bool:
    """Return whether a submitted client-derived verifier is valid."""

    try:
        return _hasher.verify(stored_hash, submitted_verifier)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False
