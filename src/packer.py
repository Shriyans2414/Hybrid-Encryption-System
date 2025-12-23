"""
packer.py

Binary package read/write helpers for the Hybrid File Encryption project.
SECURITY FIXED: Added versioning and mode validation, removed CBC mode.

File format (big-endian integers):
  MAGIC (8 bytes)                 b"HYBRIDv2"
  VERSION (1 byte)                uint8
  MODE (1 byte)                   uint8 (1 = AES-GCM)
  RSA_WRAPPED_LEN (2 bytes)       uint16 N
  RSA_WRAPPED (N bytes)
  BASE_NONCE_LEN (2 bytes)        uint16 L  (0 if not present)
  BASE_NONCE (L bytes)
  CHUNK_SIZE (4 bytes)            uint32 (0 => single-shot)

Then for each chunk:
  CHUNK_LEN (4 bytes)             uint32
  CHUNK_BYTES (CHUNK_LEN bytes)   ciphertext || tag
"""

from __future__ import annotations
import io
import struct
from typing import BinaryIO, Generator, Dict, Optional

# Constants
MAGIC = b"HYBRIDv2"   # 8 bytes - v2 indicates AES-GCM only
VERSION = 2

# Mode values (v2: only AES-GCM supported)
MODE_AES_GCM = 1
# MODE_AES_CBC_HMAC = 2  # REMOVED - not secure

# Sizes
MAGIC_LEN = len(MAGIC)
VERSION_LEN = 1
MODE_LEN = 1

# Struct formats (big-endian)
_UINT8 = ">B"
_UINT16 = ">H"
_UINT32 = ">I"

# Helper exceptions
class PackerError(Exception):
    pass

class InvalidFormatError(PackerError):
    pass

# -------------------------
# Header write / read
# -------------------------

def write_header(f: BinaryIO, *, mode: int, wrapped_key: bytes,
                 base_nonce: Optional[bytes], chunk_size: int) -> None:
    """
    Write header to file-like object `f`.
    
    Args:
      f: binary file-like object opened for writing
      mode: integer mode (only MODE_AES_GCM allowed)
      wrapped_key: RSA-wrapped AES key bytes
      base_nonce: bytes for chunked encryption (8 bytes) or None for single-shot
      chunk_size: chunk size (uint32). 0 means single-shot
    """
    if not hasattr(f, "write"):
        raise TypeError("f must be a binary file-like object with write()")
    
    # Validate mode
    if mode != MODE_AES_GCM:
        raise ValueError(f"Invalid mode: {mode}. Only AES-GCM (1) is supported")
    
    # Magic
    if len(MAGIC) != MAGIC_LEN:
        raise ValueError("Invalid MAGIC length constant")
    f.write(MAGIC)

    # Version
    f.write(struct.pack(_UINT8, VERSION))

    # Mode
    f.write(struct.pack(_UINT8, mode))

    # Wrapped key length + wrapped key bytes
    if wrapped_key is None:
        raise ValueError("wrapped_key must be provided")
    if len(wrapped_key) > 0xFFFF:
        raise ValueError("wrapped_key too large for uint16 length")
    f.write(struct.pack(_UINT16, len(wrapped_key)))
    f.write(wrapped_key)

    # Base nonce (8 bytes for chunked mode)
    if base_nonce is None:
        base_nonce = b""
    if len(base_nonce) > 0xFFFF:
        raise ValueError("base_nonce too large for uint16 length")
    f.write(struct.pack(_UINT16, len(base_nonce)))
    if len(base_nonce):
        f.write(base_nonce)

    # Chunk size (uint32)
    if chunk_size < 0 or chunk_size > 0xFFFFFFFF:
        raise ValueError("chunk_size out of uint32 range")
    f.write(struct.pack(_UINT32, chunk_size))

def read_header(f: BinaryIO) -> Dict[str, object]:
    """
    Read and parse a header from file.
    Returns a dict with keys:
      - magic (bytes)
      - version (int)
      - mode (int)
      - wrapped_key (bytes)
      - base_nonce (bytes)
      - chunk_size (int)
    
    Raises InvalidFormatError on parse errors.
    """
    if not hasattr(f, "read"):
        raise TypeError("f must be a binary file-like object with read()")

    # Read magic
    magic = f.read(MAGIC_LEN)
    if len(magic) != MAGIC_LEN or magic != MAGIC:
        raise InvalidFormatError(f"Bad magic or truncated file. Expected {MAGIC}, got {magic}")

    # Version
    b = f.read(VERSION_LEN)
    if len(b) != VERSION_LEN:
        raise InvalidFormatError("Truncated file reading version")
    version = struct.unpack(_UINT8, b)[0]
    
    # Check version compatibility
    if version != VERSION:
        raise InvalidFormatError(f"Unsupported version: {version}. Expected {VERSION}")

    # Mode
    b = f.read(MODE_LEN)
    if len(b) != MODE_LEN:
        raise InvalidFormatError("Truncated file reading mode")
    mode = struct.unpack(_UINT8, b)[0]
    
    # Validate mode
    if mode != MODE_AES_GCM:
        raise InvalidFormatError(f"Unsupported encryption mode: {mode}. Only AES-GCM (1) is supported")

    # Wrapped key len (uint16)
    b = f.read(2)
    if len(b) != 2:
        raise InvalidFormatError("Truncated file reading wrapped key length")
    wrapped_len = struct.unpack(_UINT16, b)[0]

    wrapped_key = f.read(wrapped_len)
    if len(wrapped_key) != wrapped_len:
        raise InvalidFormatError("Truncated file reading wrapped key")

    # Base nonce len (uint16)
    b = f.read(2)
    if len(b) != 2:
        raise InvalidFormatError("Truncated file reading base nonce length")
    base_nonce_len = struct.unpack(_UINT16, b)[0]

    if base_nonce_len:
        base_nonce = f.read(base_nonce_len)
        if len(base_nonce) != base_nonce_len:
            raise InvalidFormatError("Truncated file reading base nonce")
    else:
        base_nonce = b""

    # Chunk size (uint32)
    b = f.read(4)
    if len(b) != 4:
        raise InvalidFormatError("Truncated file reading chunk size")
    chunk_size = struct.unpack(_UINT32, b)[0]

    return {
        "magic": magic,
        "version": version,
        "mode": mode,
        "wrapped_key": wrapped_key,
        "base_nonce": base_nonce,
        "chunk_size": chunk_size
    }

# -------------------------
# Chunk helpers
# -------------------------

def write_chunk(f: BinaryIO, ct_with_tag: bytes) -> None:
    """
    Write a single chunk to the file.
    Format: CHUNK_LEN (4 bytes uint32) followed by CHUNK_BYTES.
    """
    if not hasattr(f, "write"):
        raise TypeError("f must be a binary file-like object with write()")
    if ct_with_tag is None:
        raise ValueError("ct_with_tag must be bytes")
    if len(ct_with_tag) > 0xFFFFFFFF:
        raise ValueError("chunk too large for uint32 length")
    f.write(struct.pack(_UINT32, len(ct_with_tag)))
    f.write(ct_with_tag)

def read_chunk(f: BinaryIO) -> Optional[bytes]:
    """
    Read a single chunk from the file.
    Returns chunk bytes or None if EOF reached.
    """
    # Read 4-byte length
    b = f.read(4)
    if b == b"":
        return None  # EOF reached
    if len(b) != 4:
        raise InvalidFormatError("Truncated file reading chunk length")
    ct_len = struct.unpack(_UINT32, b)[0]
    if ct_len == 0:
        return b""
    ct = f.read(ct_len)
    if len(ct) != ct_len:
        raise InvalidFormatError("Truncated file reading chunk bytes")
    return ct

def iter_chunks(f: BinaryIO) -> Generator[bytes, None, None]:
    """
    Generator that yields chunk bytes until EOF.
    """
    while True:
        chunk = read_chunk(f)
        if chunk is None:
            break
        yield chunk

# -------------------------
# Convenience single-shot helpers
# -------------------------

def write_single_shot(f: BinaryIO, *, mode: int, wrapped_key: bytes,
                      nonce: bytes, ciphertext_with_tag: bytes) -> None:
    """
    Write a single-shot (non-chunked) file.
    """
    if mode != MODE_AES_GCM:
        raise ValueError(f"Invalid mode for single-shot: {mode}")
    
    # For single-shot, we need 12-byte nonce but store as base_nonce
    # Save first 8 bytes as base_nonce (rest will be zeros when reconstructing)
    if len(nonce) != 12:
        raise ValueError(f"Single-shot nonce must be 12 bytes, got {len(nonce)}")
    
    # Store only first 8 bytes as base_nonce
    base_nonce = nonce[:8]
    write_header(f, mode=mode, wrapped_key=wrapped_key, 
                 base_nonce=base_nonce, chunk_size=0)
    write_chunk(f, ciphertext_with_tag)

def read_single_shot(f: BinaryIO) -> Dict[str, object]:
    """
    Read a single-shot packaged file.
    Returns {'header': header_dict, 'ciphertext': bytes}
    """
    header = read_header(f)
    if header["chunk_size"] != 0:
        raise InvalidFormatError("File is not single-shot (chunk_size != 0)")
    
    chunk = read_chunk(f)
    if chunk is None:
        raise InvalidFormatError("No ciphertext found in single-shot file")
    
    # Ensure only one chunk
    extra = read_chunk(f)
    if extra is not None:
        raise InvalidFormatError("Extra data found after single-shot chunk")
    
    return {"header": header, "ciphertext": chunk}