"""
key_mgmt.py

Key management helpers for the Hybrid File Encryption project.
SECURITY FIXED: Removed all CBC references, uses AES-GCM from crypto_lib
"""

from __future__ import annotations
import os
import stat
from typing import Optional, Dict
from . import crypto_lib

# Filenames suffixes
PUB_SUFFIX = "_pub.pem"
PRIV_SUFFIX = "_priv.pem"         # raw PEM (not recommended)
PRIV_BLOB_SUFFIX = "_priv.blob"   # recommended: PBKDF2+AESGCM blob

def _atomic_write(path: str, data: bytes, mode: int = 0o600) -> None:
    """
    Atomically write data to `path` using a temp file.
    """
    dirpath = os.path.dirname(os.path.abspath(path)) or "."
    tmp_path = os.path.join(dirpath, f".{os.path.basename(path)}.tmp")
    os.makedirs(dirpath, exist_ok=True)
    
    with open(tmp_path, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    
    try:
        os.chmod(tmp_path, mode)
    except Exception:
        pass
    
    os.replace(tmp_path, path)

def gen_keys(output_dir: str, name: str, password: Optional[str] = None,
             iterations: int = crypto_lib.PBKDF2_ITERATIONS) -> Dict[str, str]:
    """
    Generate an RSA keypair and write files to output_dir.
    
    Args:
      output_dir: directory to write keys
      name: base name for files
      password: optional passphrase. If provided, private key is protected with PBKDF2+AES-GCM.
      iterations: PBKDF2 iteration count.
    
    Returns:
      dict with 'public' and 'private' file paths.
    """
    os.makedirs(output_dir, exist_ok=True)

    # Generate RSA keypair
    priv = crypto_lib.generate_rsa_keypair()
    pub_pem = crypto_lib.export_public_pem(priv.public_key())
    priv_pem = crypto_lib.export_private_pem(priv)

    # Prepare paths
    pub_path = os.path.join(output_dir, f"{name}{PUB_SUFFIX}")
    if password is not None:
        priv_path = os.path.join(output_dir, f"{name}{PRIV_BLOB_SUFFIX}")
    else:
        priv_path = os.path.join(output_dir, f"{name}{PRIV_SUFFIX}")

    # Write public PEM (may be world-readable)
    _atomic_write(pub_path, pub_pem, mode=0o644)

    # Write private: protected blob (recommended) or raw PEM
    if password is not None:
        pw_bytes = password.encode("utf-8") if isinstance(password, str) else password
        blob = crypto_lib.protect_private_key_with_password(
            priv_pem, pw_bytes, iterations=iterations
        )
        _atomic_write(priv_path, blob, mode=0o600)
    else:
        _atomic_write(priv_path, priv_pem, mode=0o600)

    return {"public": pub_path, "private": priv_path}

def load_public_key(path: str) -> bytes:
    """
    Read and return public PEM bytes from `path`.
    Raises FileNotFoundError if missing.
    """
    if not os.path.isfile(path):
        raise FileNotFoundError(f"Public key file not found: {path}")
    with open(path, "rb") as f:
        data = f.read()
    return data

def _looks_like_blob(data: bytes) -> bool:
    """
    Heuristic: detect if `data` looks like the PBKDF2+AESGCM blob.
    Blob format: SALT (16) | ITER (4) | NONCE (12) | CT_LEN (4) | CIPHERTEXT (CT_LEN)
    """
    min_len = crypto_lib.PBKDF2_SALT_SIZE + 4 + crypto_lib.GCM_NONCE_SIZE + 4
    if len(data) < min_len:
        return False
    try:
        offset = crypto_lib.PBKDF2_SALT_SIZE + 4 + crypto_lib.GCM_NONCE_SIZE
        ct_len = int.from_bytes(data[offset: offset + 4], "big")
        if ct_len < 0:
            return False
        if len(data) >= offset + 4 + ct_len:
            return True
        return False
    except Exception:
        return False

def load_private_key(path: str, password: Optional[str] = None) -> bytes:
    """
    Load private key from `path`. Returns raw PEM bytes.
    
    Behavior:
      - If file appears to be PBKDF2 blob, password must be provided.
      - If file appears to be raw PEM, password is ignored.
    """
    if not os.path.isfile(path):
        raise FileNotFoundError(f"Private key file not found: {path}")

    with open(path, "rb") as f:
        data = f.read()

    if _looks_like_blob(data):
        if password is None:
            raise ValueError(
                "Private key file appears to be password-protected; a password is required."
            )
        pw_bytes = password.encode("utf-8") if isinstance(password, str) else password
        priv_pem = crypto_lib.unprotect_private_key_blob(data, pw_bytes)
        return priv_pem
    else:
        # assume raw PEM
        return data

# Optional CLI for manual key generation
if __name__ == "__main__":
    import argparse
    from getpass import getpass

    parser = argparse.ArgumentParser(
        description="Generate RSA keypair for Hybrid Encrypt project"
    )
    parser.add_argument("--out", "-o", default="keys", 
                       help="Output directory for keys")
    parser.add_argument("--name", "-n", default="alice",
                       help="Base name for key files")
    parser.add_argument("--protect", action="store_true",
                       help="Protect private key with password (recommended)")
    parser.add_argument("--iterations", type=int, 
                       default=crypto_lib.PBKDF2_ITERATIONS,
                       help="PBKDF2 iterations if protecting")

    args = parser.parse_args()

    if args.protect:
        passwd = getpass("Enter password to protect private key: ")
        passwd2 = getpass("Confirm password: ")
        if passwd != passwd2:
            print("Passwords do not match. Aborting.")
            raise SystemExit(1)
        paths = gen_keys(args.out, args.name, password=passwd, 
                        iterations=args.iterations)
    else:
        paths = gen_keys(args.out, args.name, password=None)

    print("Generated keys:")
    print("  public ->", paths["public"])
    print("  private ->", paths["private"])