"""Shared PBKDF2-HMAC-SHA256 + AES-256-CBC helpers for encrypted telemetry logs."""

import base64
import hashlib
import os

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

SALT_SIZE = 16
IV_SIZE = 16
KEY_SIZE = 32  # AES-256
PBKDF2_ITERATIONS = 200_000


def derive_key(passphrase: str, salt: bytes) -> bytes:
    """Derive a 256-bit AES key from a passphrase and random salt."""
    if not passphrase:
        raise ValueError("Passphrase must not be empty.")
    return hashlib.pbkdf2_hmac(
        "sha256",
        passphrase.encode("utf-8"),
        salt,
        PBKDF2_ITERATIONS,
        dklen=KEY_SIZE,
    )


def encrypt_entry(plaintext: str, passphrase: str) -> str:
    """Encrypt a text entry with a fresh random salt and IV, returning Base64."""
    salt = os.urandom(SALT_SIZE)
    iv = os.urandom(IV_SIZE)
    key = derive_key(passphrase, salt)
    cipher = AES.new(key, AES.MODE_CBC, iv)
    ciphertext = cipher.encrypt(pad(plaintext.encode("utf-8"), AES.block_size))
    return base64.b64encode(salt + iv + ciphertext).decode("ascii")


def decrypt_entry(token: str, passphrase: str) -> str:
    """Decrypt a Base64 token produced by encrypt_entry."""
    raw = base64.b64decode(token.strip())
    if len(raw) < SALT_SIZE + IV_SIZE + AES.block_size:
        raise ValueError("Encrypted entry is malformed or truncated.")
    salt = raw[:SALT_SIZE]
    iv = raw[SALT_SIZE : SALT_SIZE + IV_SIZE]
    ciphertext = raw[SALT_SIZE + IV_SIZE :]
    key = derive_key(passphrase, salt)
    cipher = AES.new(key, AES.MODE_CBC, iv)
    return unpad(cipher.decrypt(ciphertext), AES.block_size).decode("utf-8")
