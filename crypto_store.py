"""Encryption layer: envelope encryption with AES-256-GCM.

Every file gets its own random 256-bit data key (DEK).
 - The file is encrypted with the DEK (AES-GCM, fresh 12-byte nonce).
 - The DEK is encrypted ("wrapped") with the master key (AES-GCM, fresh nonce).
 - Both operations bind the ciphertext to "file id + owner id" using AES-GCM
   Associated Data (AAD), so a ciphertext cannot be swapped to another file/user.
 - Any modification of the ciphertext makes GCM authentication fail.
"""
import os
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

NONCE_LEN = 12


class IntegrityError(Exception):
    """Raised when authentication fails (tampered data, wrong key, wrong context)."""


def load_or_create_key(path: Path) -> bytes:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        key = path.read_bytes()
        if len(key) != 32:
            raise ValueError(f"{path} is not a valid 32-byte key")
        return key
    key = AESGCM.generate_key(bit_length=256)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(key)
    return key


def make_aad(file_id: str, owner_id: int) -> bytes:
    return f"securecloud|{file_id}|{owner_id}".encode()


def encrypt(master_key: bytes, plaintext: bytes, aad: bytes):
    """Return (ciphertext_blob, wrapped_key). blob = nonce || ciphertext+tag."""
    dek = AESGCM.generate_key(bit_length=256)
    n_file = os.urandom(NONCE_LEN)
    blob = n_file + AESGCM(dek).encrypt(n_file, plaintext, aad)
    n_key = os.urandom(NONCE_LEN)
    wrapped = n_key + AESGCM(master_key).encrypt(n_key, dek, aad)
    return blob, wrapped


def decrypt(master_key: bytes, blob: bytes, wrapped: bytes, aad: bytes) -> bytes:
    try:
        dek = AESGCM(master_key).decrypt(wrapped[:NONCE_LEN], wrapped[NONCE_LEN:], aad)
        return AESGCM(dek).decrypt(blob[:NONCE_LEN], blob[NONCE_LEN:], aad)
    except (InvalidTag, ValueError) as exc:
        raise IntegrityError("authentication failed") from exc
