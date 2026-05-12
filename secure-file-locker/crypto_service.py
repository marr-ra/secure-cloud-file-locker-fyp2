# crypto_service.py
# -------------------------------------------------------
# Handles all encryption, decryption, and password hashing
# for the Secure File Locker FYP project.
#
# Encryption : AES-256-CBC (industry standard)
# Key source : SHA-256 hash of (password + username)
# Password   : bcrypt hashed before storing in Firestore
# -------------------------------------------------------

import os
import hashlib
import bcrypt
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend

# PASSWORD HASHING  (for storing in Firestore)

def hash_password(plain_password: str) -> str:
    """
    Hash a plain-text password with bcrypt.
    Call this when registering a new user or changing password.
    Returns a string that is safe to store in Firestore.
    """
    hashed = bcrypt.hashpw(plain_password.encode("utf-8"), bcrypt.gensalt())
    return hashed.decode("utf-8")


def check_password(plain_password: str, hashed_password: str) -> bool:
    """
    Verify a plain-text password against a bcrypt hash.
    Call this during login instead of plain == plain comparison.
    Returns True if password matches, False otherwise.
    """
    return bcrypt.checkpw(
        plain_password.encode("utf-8"),
        hashed_password.encode("utf-8")
    )

# KEY DERIVATION  (derive AES key from password)

def derive_key(password: str, username: str) -> bytes:
    """
    Derive a 256-bit AES key from the user's password + username.

    How it works:
      SHA-256( password + ":" + username )  →  32 bytes  →  AES-256 key

    Why this is good for FYP:
      - Deterministic: same password + username always gives same key
      - So we never need to store the key anywhere
      - Key is unique per user (username acts as salt)
      - One-way: cannot reverse key back to password
    """
    raw = f"{password}:{username}".encode("utf-8")
    return hashlib.sha256(raw).digest()


# AES-256-CBC ENCRYPTION

def encrypt_file(file_bytes: bytes, key: bytes) -> bytes:
    """
    Encrypt raw file bytes using AES-256-CBC.

    Output format (what gets saved to disk / Firebase):
        [ 16 bytes IV ][ N bytes ciphertext ]

    The IV (Initialization Vector) is:
      - Randomly generated for every single file
      - NOT secret — it is prepended to the ciphertext
      - Ensures identical files produce different ciphertext each time
      - Recovered automatically during decryption
    """
    iv = os.urandom(16)                          

    cipher = Cipher(
        algorithms.AES(key),
        modes.CBC(iv),
        backend=default_backend()
    )
    encryptor = cipher.encryptor()

    padded = _pad(file_bytes)

    ciphertext = encryptor.update(padded) + encryptor.finalize()

    return iv + ciphertext


def decrypt_file(encrypted_bytes: bytes, key: bytes) -> bytes:
    """
    Decrypt bytes that were encrypted with encrypt_file().

    Splits out the IV from the first 16 bytes,
    decrypts the rest, then removes padding.
    Returns the original file bytes.
    """
    iv = encrypted_bytes[:16]                    
    ciphertext = encrypted_bytes[16:]            

    cipher = Cipher(
        algorithms.AES(key),
        modes.CBC(iv),
        backend=default_backend()
    )
    decryptor = cipher.decryptor()

    padded_plaintext = decryptor.update(ciphertext) + decryptor.finalize()

    return _unpad(padded_plaintext)              

# PKCS7 PADDING  (internal helpers)


def _pad(data: bytes) -> bytes:
    """Add PKCS7 padding so data length is a multiple of 16."""
    pad_len = 16 - (len(data) % 16)
    return data + bytes([pad_len] * pad_len)


def _unpad(data: bytes) -> bytes:
    """Remove PKCS7 padding after decryption."""
    pad_len = data[-1]
    return data[:-pad_len]