"""
stream_encrypt.py

Streaming encryption and decryption for Hybrid File Encryption.
SECURITY FIXED: Uses AES-GCM only, proper chunk authentication.
"""

from __future__ import annotations
import os
import math
import struct
from typing import Optional, Callable
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag
from . import crypto_lib, key_mgmt, packer

# Default chunk size: 4 MiB
DEFAULT_CHUNK_SIZE = 4 * 1024 * 1024

# Optional tqdm import (lazy)
try:
    from tqdm import tqdm  # type: ignore
except Exception:
    tqdm = None

# -------------------------
# Helpers
# -------------------------
def _temp_path_for(path: str) -> str:
    d = os.path.dirname(os.path.abspath(path)) or "."
    return os.path.join(d, f".{os.path.basename(path)}.tmp")

def _atomic_rename(src: str, dst: str) -> None:
    os.replace(src, dst)

def _derive_chunk_nonce(base_nonce: bytes, idx: int) -> bytes:
    """
    Derive 12-byte nonce for chunk: base_nonce (8 bytes) + chunk_index (4 bytes).
    """
    if base_nonce is None:
        raise ValueError("base_nonce required for chunked mode")
    if len(base_nonce) != 8:
        raise ValueError("base_nonce must be 8 bytes for chunked mode")
    return base_nonce + struct.pack(">I", idx)

# -------------------------
# Encryption
# -------------------------
def encrypt_file_streaming(
    pub_pem_path: str,
    in_path: str,
    out_path: str,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    use_tqdm: bool = True,
    progress_callback: Optional[Callable[[int, Optional[int]], None]] = None,
) -> None:
    """
    Encrypt a file using hybrid encryption (AES-GCM per chunk + RSA-OAEP wrap of AES key).
    """
    if not os.path.isfile(pub_pem_path):
        raise FileNotFoundError(f"Public key not found: {pub_pem_path}")
    if not os.path.isfile(in_path):
        raise FileNotFoundError(f"Input file not found: {in_path}")
    if chunk_size < 0:
        raise ValueError("chunk_size must be non-negative")

    # Load public key
    pub_pem = key_mgmt.load_public_key(pub_pem_path)

    # Generate per-file AES key (AES-256)
    aes_key = os.urandom(crypto_lib.AES_KEY_SIZE)

    # Wrap AES key with RSA-OAEP
    wrapped_key = crypto_lib.rsa_wrap_key(pub_pem, aes_key)

    # Single-shot mode (no chunking)
    if chunk_size == 0:
        with open(in_path, "rb") as fin:
            data = fin.read()
        
        # Use random 12-byte nonce for single-shot
        nonce = os.urandom(12)
        aesgcm = AESGCM(aes_key)
        ct = aesgcm.encrypt(nonce, data, None)
        
        # Write single-shot package atomically
        tmp_out = _temp_path_for(out_path)
        try:
            with open(tmp_out, "wb") as fout:
                packer.write_single_shot(
                    fout,
                    mode=packer.MODE_AES_GCM,
                    wrapped_key=wrapped_key,
                    nonce=nonce,
                    ciphertext_with_tag=ct
                )
            _atomic_rename(tmp_out, out_path)
            if progress_callback:
                progress_callback(1, 1)
            return
        except Exception:
            try:
                if os.path.exists(tmp_out):
                    os.remove(tmp_out)
            except Exception:
                pass
            raise

    # Streaming mode
    file_size = os.path.getsize(in_path)
    total_chunks = math.ceil(file_size / chunk_size) if chunk_size > 0 else 1
    
    # Generate 8-byte base nonce for chunked mode
    # Each chunk will have: nonce = base_nonce (8) + chunk_index (4)
    base_nonce = os.urandom(8)

    tmp_out = _temp_path_for(out_path)
    os.makedirs(os.path.dirname(os.path.abspath(out_path)) or ".", exist_ok=True)

    try:
        with open(in_path, "rb") as fin, open(tmp_out, "wb") as fout:
            # Write header
            packer.write_header(
                fout,
                mode=packer.MODE_AES_GCM,
                wrapped_key=wrapped_key,
                base_nonce=base_nonce,
                chunk_size=chunk_size
            )

            aesgcm = AESGCM(aes_key)
            chunk_index = 0

            # Optional progress bar
            pbar = None
            if use_tqdm and tqdm is not None:
                pbar = tqdm(total=total_chunks, unit="chunk", 
                           desc="Encrypting", leave=True)

            while True:
                block = fin.read(chunk_size)
                if not block:
                    break

                # Derive unique nonce for this chunk
                nonce = _derive_chunk_nonce(base_nonce, chunk_index)
                
                # Use chunk index as Additional Authenticated Data (AAD)
                aad = struct.pack(">I", chunk_index)
                
                # Encrypt with AES-GCM (includes authentication tag)
                ct = aesgcm.encrypt(nonce, block, aad)

                # Write chunk
                packer.write_chunk(fout, ct)

                chunk_index += 1

                if pbar is not None:
                    pbar.update(1)

                if progress_callback:
                    progress_callback(chunk_index, total_chunks)

            if pbar is not None:
                pbar.close()

            # Verify we encrypted the expected number of chunks
            if chunk_index != total_chunks:
                raise RuntimeError(
                    f"Chunk count mismatch: expected {total_chunks}, got {chunk_index}"
                )

        # Atomic rename
        _atomic_rename(tmp_out, out_path)

    except Exception:
        # Clean up temp file on failure
        try:
            if os.path.exists(tmp_out):
                os.remove(tmp_out)
        except Exception:
            pass
        raise

# -------------------------
# Decryption
# -------------------------
def decrypt_file_streaming(
    priv_path: str,
    password: Optional[str],
    in_path: str,
    out_path: str,
    use_tqdm: bool = True,
    progress_callback: Optional[Callable[[int, Optional[int]], None]] = None,
) -> None:
    """
    Decrypt file created by encrypt_file_streaming.
    """
    if not os.path.isfile(priv_path):
        raise FileNotFoundError(f"Private key not found: {priv_path}")
    if not os.path.isfile(in_path):
        raise FileNotFoundError(f"Encrypted input file not found: {in_path}")

    tmp_out = _temp_path_for(out_path)
    os.makedirs(os.path.dirname(os.path.abspath(out_path)) or ".", exist_ok=True)

    try:
        with open(in_path, "rb") as fin:
            # Read header
            header = packer.read_header(fin)
            mode = header["mode"]
            wrapped_key = header["wrapped_key"]
            base_nonce = header["base_nonce"]
            chunk_size = header["chunk_size"]

            # Validate mode (should be AES-GCM only in v2)
            if mode != packer.MODE_AES_GCM:
                raise ValueError(
                    f"Unsupported encryption mode: {mode}. "
                    "Only AES-GCM is supported in this version."
                )

            # Load private key
            priv_pem = key_mgmt.load_private_key(priv_path, password=password)

            # Unwrap AES key
            aes_key = crypto_lib.rsa_unwrap_key(priv_pem, wrapped_key)

            # Single-shot decryption
            if chunk_size == 0:
                fin.seek(0)  # Rewind to read single-shot format
                single = packer.read_single_shot(fin)
                ciphertext = single["ciphertext"]
                stored_nonce = single["header"]["base_nonce"]
                
                # Reconstruct full 12-byte nonce (single-shot stores 8 bytes)
                if len(stored_nonce) == 8:
                    nonce = stored_nonce + b"\x00\x00\x00\x00"
                elif len(stored_nonce) == 12:
                    nonce = stored_nonce
                else:
                    raise ValueError(f"Invalid nonce length in single-shot: {len(stored_nonce)}")
                
                aesgcm = AESGCM(aes_key)
                try:
                    plaintext = aesgcm.decrypt(nonce, ciphertext, None)
                except InvalidTag as e:
                    raise InvalidTag(
                        "Single-shot decryption failed (wrong key or corrupted data)"
                    ) from e
                
                with open(tmp_out, "wb") as fout:
                    fout.write(plaintext)
                _atomic_rename(tmp_out, out_path)
                
                if progress_callback:
                    progress_callback(1, 1)
                return

            # Streaming decryption
            # First, count chunks for progress reporting
            after_header_pos = fin.tell()
            total_chunks = 0
            for _ in packer.iter_chunks(fin):
                total_chunks += 1
            fin.seek(after_header_pos)

            aesgcm = AESGCM(aes_key)

            # Optional progress bar
            pbar = None
            if use_tqdm and tqdm is not None:
                pbar = tqdm(total=total_chunks, unit="chunk", 
                           desc="Decrypting", leave=True)

            with open(tmp_out, "wb") as fout:
                chunk_index = 0
                for ct in packer.iter_chunks(fin):
                    # Derive nonce for this chunk
                    nonce = _derive_chunk_nonce(base_nonce, chunk_index)
                    
                    # Use chunk index as AAD (must match encryption)
                    aad = struct.pack(">I", chunk_index)
                    
                    try:
                        pt = aesgcm.decrypt(nonce, ct, aad)
                    except InvalidTag as e:
                        # Remove partial output and re-raise
                        fout.close()
                        try:
                            if os.path.exists(tmp_out):
                                os.remove(tmp_out)
                        except Exception:
                            pass
                        raise InvalidTag(
                            f"Chunk {chunk_index} decryption failed. "
                            "Data may be corrupted or tampered with."
                        ) from e

                    fout.write(pt)
                    chunk_index += 1

                    if pbar is not None:
                        pbar.update(1)

                    if progress_callback:
                        progress_callback(chunk_index, total_chunks)

                if pbar is not None:
                    pbar.close()

                # Verify we decrypted all chunks
                if chunk_index != total_chunks:
                    raise RuntimeError(
                        f"Chunk count mismatch: expected {total_chunks}, "
                        f"decrypted {chunk_index}"
                    )

        # Atomic rename
        _atomic_rename(tmp_out, out_path)

    except Exception:
        # Clean up temp file on failure
        try:
            if os.path.exists(tmp_out):
                os.remove(tmp_out)
        except Exception:
            pass
        raise