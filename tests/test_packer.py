#!/usr/bin/env python3
"""
Unit tests for packer.py
Tests binary format reading/writing.
"""

import unittest
import os
import tempfile
import io
from hybrid_encrypt import packer, crypto_lib


class TestPacker(unittest.TestCase):
    """Test packer module."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.test_wrapped_key = os.urandom(256)  # Simulate RSA-wrapped key
        self.test_base_nonce = os.urandom(8)
        self.test_chunk_data = os.urandom(1024)  # 1KB test chunk
    
    def test_write_read_header(self):
        """Test header write/read roundtrip."""
        with tempfile.NamedTemporaryFile() as tmp:
            # Write header
            with open(tmp.name, "wb") as f:
                packer.write_header(
                    f,
                    mode=packer.MODE_AES_GCM,
                    wrapped_key=self.test_wrapped_key,
                    base_nonce=self.test_base_nonce,
                    chunk_size=4096
                )
            
            # Read header back
            with open(tmp.name, "rb") as f:
                header = packer.read_header(f)
            
            # Verify values
            self.assertEqual(header["magic"], packer.MAGIC)
            self.assertEqual(header["version"], packer.VERSION)
            self.assertEqual(header["mode"], packer.MODE_AES_GCM)
            self.assertEqual(header["wrapped_key"], self.test_wrapped_key)
            self.assertEqual(header["base_nonce"], self.test_base_nonce)
            self.assertEqual(header["chunk_size"], 4096)
    
    def test_header_no_base_nonce(self):
        """Test header with empty base_nonce."""
        with tempfile.NamedTemporaryFile() as tmp:
            with open(tmp.name, "wb") as f:
                packer.write_header(
                    f,
                    mode=packer.MODE_AES_GCM,
                    wrapped_key=self.test_wrapped_key,
                    base_nonce=None,
                    chunk_size=0  # single-shot
                )
            
            with open(tmp.name, "rb") as f:
                header = packer.read_header(f)
            
            self.assertEqual(header["base_nonce"], b"")
            self.assertEqual(header["chunk_size"], 0)
    
    def test_invalid_magic(self):
        """Test reading file with wrong magic."""
        with tempfile.NamedTemporaryFile() as tmp:
            # Write wrong magic
            with open(tmp.name, "wb") as f:
                f.write(b"WRONGMAG")  # Wrong magic
                f.write(b"\x01")  # version
                f.write(b"\x01")  # mode
            
            with open(tmp.name, "rb") as f:
                with self.assertRaises(packer.InvalidFormatError):
                    packer.read_header(f)
    
    def test_invalid_version(self):
        """Test reading unsupported version."""
        # Create a file with wrong version
        data = bytearray()
        data.extend(packer.MAGIC)
        data.extend(b"\x99")  # Wrong version
        data.extend(b"\x01")  # mode
        
        f = io.BytesIO(bytes(data))
        with self.assertRaises(packer.InvalidFormatError):
            packer.read_header(f)
    
    def test_invalid_mode(self):
        """Test writing invalid mode."""
        with tempfile.NamedTemporaryFile() as tmp:
            with open(tmp.name, "wb") as f:
                with self.assertRaises(ValueError):
                    packer.write_header(
                        f,
                        mode=99,  # Invalid mode
                        wrapped_key=self.test_wrapped_key,
                        base_nonce=self.test_base_nonce,
                        chunk_size=4096
                    )
    
    def test_write_read_chunk(self):
        """Test chunk write/read roundtrip."""
        with tempfile.NamedTemporaryFile() as tmp:
            # Write chunk
            with open(tmp.name, "wb") as f:
                packer.write_chunk(f, self.test_chunk_data)
            
            # Read chunk back
            with open(tmp.name, "rb") as f:
                chunk = packer.read_chunk(f)
            
            self.assertEqual(chunk, self.test_chunk_data)
            
            # Should be EOF now
            chunk2 = packer.read_chunk(f)
            self.assertIsNone(chunk2)
    
    def test_empty_chunk(self):
        """Test writing/reading empty chunk."""
        with tempfile.NamedTemporaryFile() as tmp:
            with open(tmp.name, "wb") as f:
                packer.write_chunk(f, b"")
            
            with open(tmp.name, "rb") as f:
                chunk = packer.read_chunk(f)
            
            self.assertEqual(chunk, b"")
    
    def test_iter_chunks(self):
        """Test chunk iteration."""
        chunks = [
            b"chunk1",
            b"chunk2",
            b"chunk3"
        ]
        
        # Write chunks
        data = bytearray()
        for chunk in chunks:
            data.extend(struct.pack(">I", len(chunk)))
            data.extend(chunk)
        
        f = io.BytesIO(bytes(data))
        
        # Iterate
        read_chunks = list(packer.iter_chunks(f))
        self.assertEqual(read_chunks, chunks)
    
    def test_write_single_shot(self):
        """Test single-shot file writing."""
        with tempfile.NamedTemporaryFile() as tmp:
            nonce = os.urandom(12)
            ciphertext = os.urandom(512)
            
            # Write single-shot
            with open(tmp.name, "wb") as f:
                packer.write_single_shot(
                    f,
                    mode=packer.MODE_AES_GCM,
                    wrapped_key=self.test_wrapped_key,
                    nonce=nonce,
                    ciphertext_with_tag=ciphertext
                )
            
            # Read back
            with open(tmp.name, "rb") as f:
                result = packer.read_single_shot(f)
            
            self.assertEqual(result["ciphertext"], ciphertext)
            self.assertEqual(result["header"]["chunk_size"], 0)
            
            # Verify stored nonce (first 8 bytes)
            stored_nonce = result["header"]["base_nonce"]
            self.assertEqual(stored_nonce, nonce[:8])
    
    def test_read_single_shot_invalid(self):
        """Test reading non-single-shot as single-shot."""
        # Write streaming header
        with tempfile.NamedTemporaryFile() as tmp:
            with open(tmp.name, "wb") as f:
                packer.write_header(
                    f,
                    mode=packer.MODE_AES_GCM,
                    wrapped_key=self.test_wrapped_key,
                    base_nonce=self.test_base_nonce,
                    chunk_size=4096  # Not single-shot
                )
            
            with open(tmp.name, "rb") as f:
                with self.assertRaises(packer.InvalidFormatError):
                    packer.read_single_shot(f)
    
    def test_truncated_file(self):
        """Test reading truncated file."""
        # Write partial header
        data = packer.MAGIC[:4]  # Only half the magic
        
        f = io.BytesIO(data)
        with self.assertRaises(packer.InvalidFormatError):
            packer.read_header(f)
        
        # Write full magic but truncated version
        data = packer.MAGIC
        
        f = io.BytesIO(data)
        with self.assertRaises(packer.InvalidFormatError):
            packer.read_header(f)
    
    def test_large_wrapped_key(self):
        """Test with large wrapped key."""
        large_key = os.urandom(1000)  # 1000 bytes
        
        with tempfile.NamedTemporaryFile() as tmp:
            with open(tmp.name, "wb") as f:
                packer.write_header(
                    f,
                    mode=packer.MODE_AES_GCM,
                    wrapped_key=large_key,
                    base_nonce=self.test_base_nonce,
                    chunk_size=4096
                )
            
            with open(tmp.name, "rb") as f:
                header = packer.read_header(f)
            
            self.assertEqual(header["wrapped_key"], large_key)
    
    def test_too_large_wrapped_key(self):
        """Test with wrapped key too large for uint16."""
        huge_key = os.urandom(70000)  # > 65535
        
        with tempfile.NamedTemporaryFile() as tmp:
            with open(tmp.name, "wb") as f:
                with self.assertRaises(ValueError):
                    packer.write_header(
                        f,
                        mode=packer.MODE_AES_GCM,
                        wrapped_key=huge_key,
                        base_nonce=self.test_base_nonce,
                        chunk_size=4096
                    )
    
    def test_chunk_too_large(self):
        """Test writing chunk too large for uint32."""
        huge_chunk = os.urandom(5_000_000_000)  # > 4GB
        
        with tempfile.NamedTemporaryFile() as tmp:
            with open(tmp.name, "wb") as f:
                with self.assertRaises(ValueError):
                    packer.write_chunk(f, huge_chunk)
    
    def test_complete_file_roundtrip(self):
        """Test complete file write/read roundtrip."""
        with tempfile.NamedTemporaryFile() as tmp:
            # Write complete file
            with open(tmp.name, "wb") as f:
                # Header
                packer.write_header(
                    f,
                    mode=packer.MODE_AES_GCM,
                    wrapped_key=self.test_wrapped_key,
                    base_nonce=self.test_base_nonce,
                    chunk_size=1024
                )
                
                # Chunks
                for i in range(3):
                    chunk = f"chunk{i}".encode() * 100
                    packer.write_chunk(f, chunk)
            
            # Read back
            with open(tmp.name, "rb") as f:
                header = packer.read_header(f)
                
                self.assertEqual(header["mode"], packer.MODE_AES_GCM)
                self.assertEqual(header["chunk_size"], 1024)
                
                # Read chunks
                chunks = list(packer.iter_chunks(f))
                self.assertEqual(len(chunks), 3)
                
                for i, chunk in enumerate(chunks):
                    expected = f"chunk{i}".encode() * 100
                    self.assertEqual(chunk, expected)


if __name__ == '__main__':
    import struct
    unittest.main(verbosity=2)