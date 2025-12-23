#!/usr/bin/env python3
"""
Unit tests for key_mgmt.py
Tests key generation, loading, and blob detection.
"""

import unittest
import os
import tempfile
import stat
from hybrid_encrypt import key_mgmt, crypto_lib


class TestKeyMgmt(unittest.TestCase):
    """Test key_mgmt module."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.test_password = "test_password_123"
        self.temp_dir = tempfile.mkdtemp()
    
    def tearDown(self):
        """Clean up test fixtures."""
        import shutil
        if os.path.exists(self.temp_dir):
            shutil.rmtree(self.temp_dir)
    
    def test_gen_keys_with_password(self):
        """Test key generation with password protection."""
        paths = key_mgmt.gen_keys(
            output_dir=self.temp_dir,
            name="alice",
            password=self.test_password
        )
        
        # Check files exist
        self.assertTrue(os.path.exists(paths["public"]))
        self.assertTrue(os.path.exists(paths["private"]))
        
        # Check file extensions
        self.assertTrue(paths["public"].endswith("_pub.pem"))
        self.assertTrue(paths["private"].endswith("_priv.blob"))
        
        # Check permissions (on POSIX systems)
        if hasattr(os, 'stat'):
            pub_stat = os.stat(paths["public"])
            priv_stat = os.stat(paths["private"])
            
            # Public key should be readable
            self.assertTrue(pub_stat.st_mode & stat.S_IRUSR)
            # Private key should be owner-only
            self.assertFalse(priv_stat.st_mode & stat.S_IRGRP)
            self.assertFalse(priv_stat.st_mode & stat.S_IROTH)
    
    def test_gen_keys_without_password(self):
        """Test key generation without password (unencrypted PEM)."""
        paths = key_mgmt.gen_keys(
            output_dir=self.temp_dir,
            name="bob",
            password=None
        )
        
        self.assertTrue(os.path.exists(paths["public"]))
        self.assertTrue(os.path.exists(paths["private"]))
        self.assertTrue(paths["private"].endswith("_priv.pem"))
        
        # Should be able to load without password
        priv_data = key_mgmt.load_private_key(paths["private"], password=None)
        self.assertIn(b"PRIVATE KEY", priv_data)
    
    def test_load_public_key(self):
        """Test loading public key."""
        # Generate keys first
        paths = key_mgmt.gen_keys(
            output_dir=self.temp_dir,
            name="test",
            password=self.test_password
        )
        
        # Load public key
        pub_data = key_mgmt.load_public_key(paths["public"])
        self.assertIn(b"PUBLIC KEY", pub_data)
        
        # Non-existent file
        with self.assertRaises(FileNotFoundError):
            key_mgmt.load_public_key("/non/existent/file.pem")
    
    def test_load_private_key_protected(self):
        """Test loading password-protected private key."""
        paths = key_mgmt.gen_keys(
            output_dir=self.temp_dir,
            name="test",
            password=self.test_password
        )
        
        # Load with correct password
        priv_pem = key_mgmt.load_private_key(
            paths["private"],
            password=self.test_password
        )
        self.assertIn(b"PRIVATE KEY", priv_pem)
        
        # Load without password should fail
        with self.assertRaises(ValueError):
            key_mgmt.load_private_key(paths["private"], password=None)
        
        # Load with wrong password should fail
        with self.assertRaises(Exception):
            key_mgmt.load_private_key(
                paths["private"],
                password="wrong_password"
            )
    
    def test_load_private_key_unprotected(self):
        """Test loading unprotected private key."""
        paths = key_mgmt.gen_keys(
            output_dir=self.temp_dir,
            name="test",
            password=None
        )
        
        # Should load without password
        priv_pem = key_mgmt.load_private_key(paths["private"], password=None)
        self.assertIn(b"PRIVATE KEY", priv_pem)
        
        # Password should be ignored for unprotected keys
        priv_pem2 = key_mgmt.load_private_key(
            paths["private"],
            password="some_password"
        )
        self.assertEqual(priv_pem, priv_pem2)
    
    def test_looks_like_blob(self):
        """Test blob detection heuristic."""
        # Create a valid blob
        priv_key = crypto_lib.generate_rsa_keypair()
        priv_pem = crypto_lib.export_private_pem(priv_key)
        blob = crypto_lib.protect_private_key_with_password(
            priv_pem,
            b"password"
        )
        
        self.assertTrue(key_mgmt._looks_like_blob(blob))
        
        # PEM should not look like blob
        self.assertFalse(key_mgmt._looks_like_blob(priv_pem))
        
        # Too short data
        self.assertFalse(key_mgmt._looks_like_blob(b"short"))
        
        # Malformed blob
        fake_blob = os.urandom(50)
        # This might return True or False depending on random bytes
        # Just ensure it doesn't crash
        key_mgmt._looks_like_blob(fake_blob)
    
    def test_atomic_write(self):
        """Test atomic file writing."""
        test_file = os.path.join(self.temp_dir, "test.txt")
        test_data = b"test data for atomic write"
        
        # Write atomically
        key_mgmt._atomic_write(test_file, test_data, mode=0o600)
        
        # Check file exists with correct content
        self.assertTrue(os.path.exists(test_file))
        with open(test_file, "rb") as f:
            content = f.read()
        self.assertEqual(content, test_data)
        
        # Temp file should not exist
        temp_files = [f for f in os.listdir(self.temp_dir) 
                     if f.startswith(".test.txt")]
        self.assertEqual(len(temp_files), 0)
    
    def test_key_generation_twice(self):
        """Test that generating keys twice doesn't conflict."""
        # Generate first set
        paths1 = key_mgmt.gen_keys(
            output_dir=self.temp_dir,
            name="alice",
            password=self.test_password
        )
        
        # Generate second set (should overwrite or create new?)
        paths2 = key_mgmt.gen_keys(
            output_dir=self.temp_dir,
            name="alice",
            password="different_password"
        )
        
        # Should be same paths
        self.assertEqual(paths1["public"], paths2["public"])
        self.assertEqual(paths1["private"], paths2["private"])
        
        # New password should work
        priv_pem = key_mgmt.load_private_key(
            paths2["private"],
            password="different_password"
        )
        self.assertIn(b"PRIVATE KEY", priv_pem)
    
    def test_different_names(self):
        """Test generating keys with different names."""
        paths_alice = key_mgmt.gen_keys(
            output_dir=self.temp_dir,
            name="alice",
            password="alice_password"
        )
        
        paths_bob = key_mgmt.gen_keys(
            output_dir=self.temp_dir,
            name="bob",
            password="bob_password"
        )
        
        self.assertNotEqual(paths_alice["public"], paths_bob["public"])
        self.assertNotEqual(paths_alice["private"], paths_bob["private"])
        
        # Both should exist
        self.assertTrue(os.path.exists(paths_alice["public"]))
        self.assertTrue(os.path.exists(paths_alice["private"]))
        self.assertTrue(os.path.exists(paths_bob["public"]))
        self.assertTrue(os.path.exists(paths_bob["private"]))
    
    def test_custom_iterations(self):
        """Test key generation with custom PBKDF2 iterations."""
        paths = key_mgmt.gen_keys(
            output_dir=self.temp_dir,
            name="test",
            password=self.test_password,
            iterations=5000  # Custom iteration count
        )
        
        # Should still load correctly
        priv_pem = key_mgmt.load_private_key(
            paths["private"],
            password=self.test_password
        )
        self.assertIn(b"PRIVATE KEY", priv_pem)


if __name__ == '__main__':
    unittest.main(verbosity=2)