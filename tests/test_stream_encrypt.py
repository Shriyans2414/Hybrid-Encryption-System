#!/usr/bin/env python3
"""
Unit tests for stream_encrypt.py
Tests file encryption/decryption with various modes.
"""

import unittest
import os
import tempfile
import random
import string
from hybrid_encrypt import stream_encrypt, key_mgmt, packer


class TestStreamEncrypt(unittest.TestCase):
    """Test stream_encrypt module."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.temp_dir = tempfile.mkdtemp()
        
        # Generate test keys
        self.key_paths = key_mgmt.gen_keys(
            output_dir=self.temp_dir,
            name="test",
            password="test_password"
        )
        
        # Create test files of various sizes
        self.create_test_files()
    
    def tearDown(self):
        """Clean up test fixtures."""
        import shutil
        if os.path.exists(self.temp_dir):
            shutil.rmtree(self.temp_dir)
    
    def create_test_files(self):
        """Create test files of various sizes."""
        # Small file (1KB)
        self.small_file = os.path.join(self.temp_dir, "small.txt")
        small_data = ''.join(random.choices(string.printable, k=1024)).encode()
        with open(self.small_file, "wb") as f:
            f.write(small_data)
        
        # Medium file (1MB)
        self.medium_file = os.path.join(self.temp_dir, "medium.dat")
        medium_data = os.urandom(1024 * 1024)  # 1MB
        with open(self.medium_file, "wb") as f:
            f.write(medium_data)
        
        # Empty file
        self.empty_file = os.path.join(self.temp_dir, "empty.txt")
        with open(self.empty_file, "wb") as f:
            pass
    
    def test_encrypt_decrypt_small_file(self):
        """Test encrypt/decrypt small file."""
        encrypted = os.path.join(self.temp_dir, "small.enc")
        decrypted = os.path.join(self.temp_dir, "small_decrypted.txt")
        
        # Encrypt
        stream_encrypt.encrypt_file_streaming(
            pub_pem_path=self.key_paths["public"],
            in_path=self.small_file,
            out_path=encrypted,
            chunk_size=4096,
            use_tqdm=False
        )
        
        # Verify file exists
        self.assertTrue(os.path.exists(encrypted))
        self.assertGreater(os.path.getsize(encrypted), 
                          os.path.getsize(self.small_file))
        
        # Decrypt
        stream_encrypt.decrypt_file_streaming(
            priv_path=self.key_paths["private"],
            password="test_password",
            in_path=encrypted,
            out_path=decrypted,
            use_tqdm=False
        )
        
        # Verify decryption
        with open(self.small_file, "rb") as f:
            original = f.read()
        with open(decrypted, "rb") as f:
            restored = f.read()
        
        self.assertEqual(original, restored)
    
    def test_encrypt_decrypt_large_file(self):
        """Test encrypt/decrypt medium file."""
        encrypted = os.path.join(self.temp_dir, "medium.enc")
        decrypted = os.path.join(self.temp_dir, "medium_decrypted.dat")
        
        # Encrypt with 64KB chunks
        stream_encrypt.encrypt_file_streaming(
            pub_pem_path=self.key_paths["public"],
            in_path=self.medium_file,
            out_path=encrypted,
            chunk_size=65536,
            use_tqdm=False
        )
        
        # Decrypt
        stream_encrypt.decrypt_file_streaming(
            priv_path=self.key_paths["private"],
            password="test_password",
            in_path=encrypted,
            out_path=decrypted,
            use_tqdm=False
        )
        
        # Verify
        with open(self.medium_file, "rb") as f:
            original = f.read()
        with open(decrypted, "rb") as f:
            restored = f.read()
        
        self.assertEqual(original, restored)
    
    def test_single_shot_encryption(self):
        """Test single-shot (non-chunked) encryption."""
        encrypted = os.path.join(self.temp_dir, "single.enc")
        decrypted = os.path.join(self.temp_dir, "single_decrypted.txt")
        
        # Encrypt with chunk_size=0 (single-shot)
        stream_encrypt.encrypt_file_streaming(
            pub_pem_path=self.key_paths["public"],
            in_path=self.small_file,
            out_path=encrypted,
            chunk_size=0,  # Single-shot
            use_tqdm=False
        )
        
        # Verify it's single-shot by checking header
        with open(encrypted, "rb") as f:
            header = packer.read_header(f)
        self.assertEqual(header["chunk_size"], 0)
        
        # Decrypt
        stream_encrypt.decrypt_file_streaming(
            priv_path=self.key_paths["private"],
            password="test_password",
            in_path=encrypted,
            out_path=decrypted,
            use_tqdm=False
        )
        
        # Verify
        with open(self.small_file, "rb") as f:
            original = f.read()
        with open(decrypted, "rb") as f:
            restored = f.read()
        
        self.assertEqual(original, restored)
    
    def test_encrypt_empty_file(self):
        """Test encrypting empty file."""
        encrypted = os.path.join(self.temp_dir, "empty.enc")
        decrypted = os.path.join(self.temp_dir, "empty_decrypted.txt")
        
        # Encrypt
        stream_encrypt.encrypt_file_streaming(
            pub_pem_path=self.key_paths["public"],
            in_path=self.empty_file,
            out_path=encrypted,
            chunk_size=4096,
            use_tqdm=False
        )
        
        # Should create file
        self.assertTrue(os.path.exists(encrypted))
        self.assertGreater(os.path.getsize(encrypted), 0)
        
        # Decrypt
        stream_encrypt.decrypt_file_streaming(
            priv_path=self.key_paths["private"],
            password="test_password",
            in_path=encrypted,
            out_path=decrypted,
            use_tqdm=False
        )
        
        # Should be empty
        self.assertEqual(os.path.getsize(decrypted), 0)
    
    def test_wrong_password(self):
        """Test decryption with wrong password."""
        encrypted = os.path.join(self.temp_dir, "test.enc")
        decrypted = os.path.join(self.temp_dir, "test_decrypted.txt")
        
        # Encrypt
        stream_encrypt.encrypt_file_streaming(
            pub_pem_path=self.key_paths["public"],
            in_path=self.small_file,
            out_path=encrypted,
            chunk_size=4096,
            use_tqdm=False
        )
        
        # Try to decrypt with wrong password
        with self.assertRaises(Exception):
            stream_encrypt.decrypt_file_streaming(
                priv_path=self.key_paths["private"],
                password="wrong_password",
                in_path=encrypted,
                out_path=decrypted,
                use_tqdm=False
            )
        
        # File should not exist (or be partial)
        if os.path.exists(decrypted):
            os.unlink(decrypted)
    
    def test_wrong_private_key(self):
        """Test decryption with wrong private key."""
        # Generate another key pair
        other_paths = key_mgmt.gen_keys(
            output_dir=self.temp_dir,
            name="other",
            password="other_password"
        )
        
        encrypted = os.path.join(self.temp_dir, "test.enc")
        decrypted = os.path.join(self.temp_dir, "test_decrypted.txt")
        
        # Encrypt with first key
        stream_encrypt.encrypt_file_streaming(
            pub_pem_path=self.key_paths["public"],
            in_path=self.small_file,
            out_path=encrypted,
            chunk_size=4096,
            use_tqdm=False
        )
        
        # Try to decrypt with different private key
        with self.assertRaises(Exception):
            stream_encrypt.decrypt_file_streaming(
                priv_path=other_paths["private"],
                password="other_password",
                in_path=encrypted,
                out_path=decrypted,
                use_tqdm=False
            )
    
    def test_progress_callback(self):
        """Test progress callback functionality."""
        encrypted = os.path.join(self.temp_dir, "progress.enc")
        
        # Track progress
        progress_log = []
        
        def progress_callback(processed, total):
            progress_log.append((processed, total))
        
        # Encrypt with callback
        stream_encrypt.encrypt_file_streaming(
            pub_pem_path=self.key_paths["public"],
            in_path=self.medium_file,
            out_path=encrypted,
            chunk_size=65536,  # 64KB chunks
            use_tqdm=False,
            progress_callback=progress_callback
        )
        
        # Should have called callback multiple times
        self.assertGreater(len(progress_log), 0)
        
        # Last call should be complete
        last_processed, last_total = progress_log[-1]
        self.assertGreater(last_total, 0)
        self.assertEqual(last_processed, last_total)
    
    def test_file_not_found(self):
        """Test error when input file doesn't exist."""
        with self.assertRaises(FileNotFoundError):
            stream_encrypt.encrypt_file_streaming(
                pub_pem_path=self.key_paths["public"],
                in_path="/non/existent/file",
                out_path=os.path.join(self.temp_dir, "out.enc"),
                use_tqdm=False
            )
    
    def test_public_key_not_found(self):
        """Test error when public key doesn't exist."""
        with self.assertRaises(FileNotFoundError):
            stream_encrypt.encrypt_file_streaming(
                pub_pem_path="/non/existent/key.pem",
                in_path=self.small_file,
                out_path=os.path.join(self.temp_dir, "out.enc"),
                use_tqdm=False
            )
    
    def test_private_key_not_found(self):
        """Test error when private key doesn't exist."""
        encrypted = os.path.join(self.temp_dir, "test.enc")
        
        # Encrypt first
        stream_encrypt.encrypt_file_streaming(
            pub_pem_path=self.key_paths["public"],
            in_path=self.small_file,
            out_path=encrypted,
            use_tqdm=False
        )
        
        # Try to decrypt with non-existent key
        with self.assertRaises(FileNotFoundError):
            stream_encrypt.decrypt_file_streaming(
                priv_path="/non/existent/key.blob",
                password="test_password",
                in_path=encrypted,
                out_path=os.path.join(self.temp_dir, "out.txt"),
                use_tqdm=False
            )
    
    def test_tampered_file(self):
        """Test that tampered encrypted file fails decryption."""
        encrypted = os.path.join(self.temp_dir, "test.enc")
        decrypted = os.path.join(self.temp_dir, "test_decrypted.txt")
        
        # Encrypt
        stream_encrypt.encrypt_file_streaming(
            pub_pem_path=self.key_paths["public"],
            in_path=self.small_file,
            out_path=encrypted,
            chunk_size=4096,
            use_tqdm=False
        )
        
        # Tamper with the file (flip some bits)
        with open(encrypted, "rb") as f:
            data = bytearray(f.read())
        
        # Tamper somewhere in the middle (not in header)
        if len(data) > 100:
            tamper_pos = len(data) // 2
            data[tamper_pos] ^= 0xFF  # Flip all bits
        
        with open(encrypted, "wb") as f:
            f.write(data)
        
        # Decryption should fail
        with self.assertRaises(Exception):
            stream_encrypt.decrypt_file_streaming(
                priv_path=self.key_paths["private"],
                password="test_password",
                in_path=encrypted,
                out_path=decrypted,
                use_tqdm=False
            )
    
    def test_different_chunk_sizes(self):
        """Test encryption with various chunk sizes."""
        test_sizes = [
            1024,      # 1KB
            4096,      # 4KB
            65536,     # 64KB
            1048576,   # 1MB
            0,         # single-shot
        ]
        
        for chunk_size in test_sizes:
            with self.subTest(chunk_size=chunk_size):
                encrypted = os.path.join(self.temp_dir, f"test_{chunk_size}.enc")
                decrypted = os.path.join(self.temp_dir, f"test_{chunk_size}_decrypted.txt")
                
                # Encrypt
                stream_encrypt.encrypt_file_streaming(
                    pub_pem_path=self.key_paths["public"],
                    in_path=self.small_file,
                    out_path=encrypted,
                    chunk_size=chunk_size,
                    use_tqdm=False
                )
                
                # Decrypt
                stream_encrypt.decrypt_file_streaming(
                    priv_path=self.key_paths["private"],
                    password="test_password",
                    in_path=encrypted,
                    out_path=decrypted,
                    use_tqdm=False
                )
                
                # Verify
                with open(self.small_file, "rb") as f:
                    original = f.read()
                with open(decrypted, "rb") as f:
                    restored = f.read()
                
                self.assertEqual(original, restored,
                                f"Failed with chunk_size={chunk_size}")
    
    def test_unprotected_private_key(self):
        """Test with unprotected private key (raw PEM)."""
        # Generate unprotected key
        unprotected_paths = key_mgmt.gen_keys(
            output_dir=self.temp_dir,
            name="unprotected",
            password=None  # No password
        )
        
        encrypted = os.path.join(self.temp_dir, "unprotected.enc")
        decrypted = os.path.join(self.temp_dir, "unprotected_decrypted.txt")
        
        # Encrypt
        stream_encrypt.encrypt_file_streaming(
            pub_pem_path=unprotected_paths["public"],
            in_path=self.small_file,
            out_path=encrypted,
            use_tqdm=False
        )
        
        # Decrypt (no password needed)
        stream_encrypt.decrypt_file_streaming(
            priv_path=unprotected_paths["private"],
            password=None,  # No password for unprotected key
            in_path=encrypted,
            out_path=decrypted,
            use_tqdm=False
        )
        
        # Verify
        with open(self.small_file, "rb") as f:
            original = f.read()
        with open(decrypted, "rb") as f:
            restored = f.read()
        
        self.assertEqual(original, restored)


if __name__ == '__main__':
    unittest.main(verbosity=2)