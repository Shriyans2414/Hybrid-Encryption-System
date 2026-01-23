"""
crypto_lib.py
Core cryptographic primitives for the Hybrid File Encryption project.
SECURITY FIXED VERSION: All CBC replaced with AES-GCM
"""

from __future__ import annotations
import os
import struct
from typing import Tuple, Optional
from cryptography.hazmat.primitives.asymmetric import rsa, padding as asym_padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.exceptions import InvalidTag

# Recommended constants
RSA_KEY_SIZE = 2048
RSA_PUBLIC_EXPONENT = 65537
AES_KEY_SIZE = 32                # 256-bit AES key
GCM_NONCE_SIZE = 12              # 96-bit nonce (recommended for GCM)
GCM_TAG_SIZE = 16                # 128-bit tag
PBKDF2_SALT_SIZE = 16            # salt for PBKDF2
PBKDF2_ITERATIONS = 200_000      # recommended baseline
RSA_WRAPPED_KEY_SIZE = RSA_KEY_SIZE // 8
PRIVATE_KEY_AAD = b"HybridEncryption:v2:PBKDF2+AESGCM"

# ---------------------------
# RSA key generation & PEM I/O
# ---------------------------

def generate_rsa_keypair(key_size: int = RSA_KEY_SIZE, 
                         public_exponent: int = RSA_PUBLIC_EXPONENT) -> rsa.RSAPrivateKey:
    """
    Generate an RSA private key object.
    """
    return rsa.generate_private_key(
        public_exponent=public_exponent, 
        key_size=key_size
    )

def export_public_pem(pubkey: rsa.RSAPublicKey) -> bytes:
    """
    Export RSA public key in PEM format.
    """
    return pubkey.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

def export_private_pem(privkey: rsa.RSAPrivateKey) -> bytes:
    """
    Export RSA private key as unencrypted PEM bytes (PKCS8).
    Note: For production, protect with password using protect_private_key_with_password()
    """
    return privkey.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    )

def load_public_pem(pem_bytes: bytes) -> rsa.RSAPublicKey:
    """
    Load a public key object from PEM bytes.
    """
    return serialization.load_pem_public_key(pem_bytes)

def load_private_pem(pem_bytes: bytes, password: Optional[bytes] = None) -> rsa.RSAPrivateKey:
    """
    Load a private key object from PEM bytes.
    """
    return serialization.load_pem_private_key(pem_bytes, password=password)

# ---------------------------
# PBKDF2 + AES-GCM for private key protection
# ---------------------------

def protect_private_key_with_password(priv_pem: bytes, password: bytes,
                                      iterations: int = PBKDF2_ITERATIONS,
                                      salt: Optional[bytes] = None) -> bytes:
    """
    Protect raw private key PEM bytes using PBKDF2-HMAC-SHA256 + AES-GCM.
    Returns binary blob: SALT(16) || ITER(4 BE) || NONCE(12) || CT_LEN(4 BE) || CIPHERTEXT_BYTES
    """
    if salt is None:
        salt = os.urandom(PBKDF2_SALT_SIZE)
    if len(salt) != PBKDF2_SALT_SIZE:
        raise ValueError(f"salt must be {PBKDF2_SALT_SIZE} bytes")

    # Derive key using PBKDF2
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,  # 256-bit key for AES-256
        salt=salt,
        iterations=iterations
    )
    key = kdf.derive(password)

    # Encrypt with AES-GCM
    aesgcm = AESGCM(key)
    nonce = os.urandom(GCM_NONCE_SIZE)
    ciphertext = aesgcm.encrypt(nonce, priv_pem, PRIVATE_KEY_AAD)

    # Build blob
    blob = bytearray()
    blob += salt
    blob += struct.pack(">I", iterations)
    blob += nonce
    blob += struct.pack(">I", len(ciphertext))
    blob += ciphertext
    return bytes(blob)

def unprotect_private_key_blob(blob: bytes, password: bytes) -> bytes:
    """
    Decrypt private key blob protected with protect_private_key_with_password().
    Raises InvalidTag on authentication failure.
    """
    min_len = PBKDF2_SALT_SIZE + 4 + GCM_NONCE_SIZE + 4
    if len(blob) < min_len:
        raise ValueError("private key blob too short / malformed")

    offset = 0
    salt = blob[offset: offset + PBKDF2_SALT_SIZE]
    offset += PBKDF2_SALT_SIZE
    iterations = struct.unpack(">I", blob[offset: offset + 4])[0]
    offset += 4
    nonce = blob[offset: offset + GCM_NONCE_SIZE]
    offset += GCM_NONCE_SIZE
    ct_len = struct.unpack(">I", blob[offset: offset + 4])[0]
    offset += 4

    if len(blob) < offset + ct_len:
        raise ValueError("private key blob truncated")

    ciphertext = blob[offset: offset + ct_len]

    # Derive key
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=iterations
    )
    key = kdf.derive(password)

    # Decrypt with AES-GCM
    aesgcm = AESGCM(key)
    try:
        priv_pem = aesgcm.decrypt(nonce, ciphertext, PRIVATE_KEY_AAD)
    except InvalidTag as e:
        raise InvalidTag("Failed to decrypt private key blob (wrong password or corrupted data)") from e

    return priv_pem

# ---------------------------
# RSA-OAEP wrap / unwrap
# ---------------------------

def rsa_wrap_key(pub_pem: bytes, key_bytes: bytes) -> bytes:
    """
    Wrap (encrypt) a small key using RSA-OAEP with SHA-256.
    """
    pub = load_public_pem(pub_pem)
    ciphertext = pub.encrypt(
        key_bytes,
        asym_padding.OAEP(
            mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )
    return ciphertext

def rsa_unwrap_key(priv_pem: bytes, wrapped: bytes, 
                   password: Optional[bytes] = None) -> bytes:
    """
    Unwrap (decrypt) an RSA-OAEP-wrapped key.
    """
    priv = load_private_pem(priv_pem, password=password)
    result = priv.decrypt(
        wrapped,
        asym_padding.OAEP(
            mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )
    return result

# ---------------------------
# AES-GCM helpers for bytes
# ---------------------------

def aesgcm_encrypt_bytes(key: bytes, plaintext: bytes, 
                         associated_data: Optional[bytes] = None) -> Tuple[bytes, bytes]:
    """
    AES-GCM encrypt plaintext bytes with given key (16/24/32 bytes).
    Returns (nonce, ciphertext_with_tag).
    """
    if len(key) not in (16, 24, 32):
        raise ValueError("AES key must be 16/24/32 bytes (AES-128/192/256)")

    nonce = os.urandom(GCM_NONCE_SIZE)
    aesgcm = AESGCM(key)
    ct = aesgcm.encrypt(nonce, plaintext, associated_data)
    return nonce, ct

def aesgcm_decrypt_bytes(key: bytes, nonce: bytes, ct_with_tag: bytes,
                         associated_data: Optional[bytes] = None) -> bytes:
    """
    AES-GCM decrypt. Raises InvalidTag if authentication fails.
    """
    if len(key) not in (16, 24, 32):
        raise ValueError("AES key must be 16/24/32 bytes")
    if len(nonce) != GCM_NONCE_SIZE:
        raise ValueError(f"nonce must be {GCM_NONCE_SIZE} bytes")

    aesgcm = AESGCM(key)
    plaintext = aesgcm.decrypt(nonce, ct_with_tag, associated_data)
    return plaintext

# ---------------------------
# Convenience file helpers
# ---------------------------

def save_protected_private_key_file(path: str, priv_pem: bytes, 
                                    password: bytes, 
                                    iterations: int = PBKDF2_ITERATIONS) -> None:
    """
    Protect private PEM and write blob to file.
    """
    blob = protect_private_key_with_password(priv_pem, password, iterations=iterations)
    with open(path, "wb") as f:
        f.write(blob)

def load_protected_private_key_file(path: str, password: bytes) -> bytes:
    """
    Read blob from file and unprotect with password.
    """
    with open(path, "rb") as f:
        blob = f.read()
    return unprotect_private_key_blob(blob, password)

# ---------------------------
# Self-test
# ---------------------------

if __name__ == "__main__":
    print("crypto_lib self-test: generating RSA keypair ...")
    priv = generate_rsa_keypair()
    pub_pem = export_public_pem(priv.public_key())
    priv_pem = export_private_pem(priv)
    print(" - Generated RSA keypair")

    print(" - Testing AES-GCM roundtrip ...")
    key = os.urandom(32)
    nonce, ct = aesgcm_encrypt_bytes(key, b"hello world")
    pt = aesgcm_decrypt_bytes(key, nonce, ct)
    assert pt == b"hello world"
    print("   AES-GCM OK")

    print(" - Testing RSA wrap/unwrap ...")
    wrapped = rsa_wrap_key(pub_pem, key)
    unwrapped = rsa_unwrap_key(priv_pem, wrapped)
    assert unwrapped == key
    print("   RSA wrap/unwrap OK")

    print(" - Testing PBKDF2 protect/unprotect private key ...")
    pw = b"my password"
    blob = protect_private_key_with_password(priv_pem, pw)
    recovered = unprotect_private_key_blob(blob, pw)
    assert recovered == priv_pem
    print("   PBKDF2 protect/unprotect OK")
    
    print("All checks passed.")