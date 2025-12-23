#!/usr/bin/env python3
"""
Unit tests for crypto_lib.py
Tests RSA, AES-GCM, PBKDF2, and key wrapping functionality.
"""

import unittest
import os
import tempfile
from hybrid_encrypt import crypto_lib


class TestCryptoLib(unittest.TestCase):
    """Test crypto_lib module."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.test_password = b"test_password_123"
        self.test_plaintext = b"Hello, this is a test message for AES-GCM encryption!"
        self.aes_key = os.urandom(32)  # 256-bit key
        
    def test_rsa_key_generation(self):
        """Test RSA key pair generation."""
        priv_key = crypto_lib.generate_rsa_keypair()
        self.assertIsNotNone(priv_key)
        self.assertEqual(priv_key.key_size, crypto_lib.RSA_KEY_SIZE)
        
        # Export and import public key
        pub_pem = crypto_lib.export_public_pem(priv_key.public_key())
        pub_key = crypto_lib.load_public_pem(pub_pem)
        self.assertEqual(pub_key.public_numbers(), 
                        priv_key.public_key().public_numbers())
    
    def test_private_key_export_import(self):
        """Test private key PEM export/import."""
        priv_key = crypto_lib.generate_rsa_keypair()
        priv_pem = crypto_lib.export_private_pem(priv_key)
        
        # Load without password (unencrypted PEM)
        loaded_key = crypto_lib.load_private_pem(priv_pem)
        self.assertEqual(loaded_key.private_numbers(),
                        priv_key.private_numbers())
    
    def test_aes_gcm_encrypt_decrypt(self):
        """Test AES-GCM encryption/decryption roundtrip."""
        # Test with 256-bit key
        nonce, ciphertext = crypto_lib.aesgcm_encrypt_bytes(
            self.aes_key, 
            self.test_plaintext
        )
        
        # Verify decryption works
        decrypted = crypto_lib.aesgcm_decrypt_bytes(
            self.aes_key, 
            nonce, 
            ciphertext
        )
        self.assertEqual(decrypted, self.test_plaintext)
        
        # Test with associated data
        aad = b"additional authenticated data"
        nonce, ciphertext = crypto_lib.aesgcm_encrypt_bytes(
            self.aes_key, 
            self.test_plaintext,
            aad
        )
        decrypted = crypto_lib.aesgcm_decrypt_bytes(
            self.aes_key, 
            nonce, 
            ciphertext,
            aad
        )
        self.assertEqual(decrypted, self.test_plaintext)
    
    def test_aes_gcm_tamper_detection(self):
        """Test that AES-GCM detects tampered ciphertext."""
        nonce, ciphertext = crypto_lib.aesgcm_encrypt_bytes(
            self.aes_key, 
            self.test_plaintext
        )
        
        # Tamper with ciphertext
        tampered = bytearray(ciphertext)
        if len(tampered) > 10:
            tampered[5] ^= 0x01  # Flip a bit
        
        # Should raise InvalidTag
        with self.assertRaises(Exception) as context:
            crypto_lib.aesgcm_decrypt_bytes(
                self.aes_key, 
                nonce, 
                bytes(tampered)
            )
        
        # Tamper with nonce
        tampered_nonce = bytearray(nonce)
        tampered_nonce[0] ^= 0x01
        
        with self.assertRaises(Exception) as context:
            crypto_lib.aesgcm_decrypt_bytes(
                self.aes_key, 
                bytes(tampered_nonce), 
                ciphertext
            )
    
    def test_aes_gcm_wrong_key(self):
        """Test AES-GCM fails with wrong key."""
        nonce, ciphertext = crypto_lib.aesgcm_encrypt_bytes(
            self.aes_key, 
            self.test_plaintext
        )
        
        wrong_key = os.urandom(32)
        
        with self.assertRaises(Exception) as context:
            crypto_lib.aesgcm_decrypt_bytes(
                wrong_key, 
                nonce, 
                ciphertext
            )
    
    def test_protect_unprotect_private_key(self):
        """Test PBKDF2 + AES-GCM private key protection."""
        # Create a test private key
        priv_key = crypto_lib.generate_rsa_keypair()
        priv_pem = crypto_lib.export_private_pem(priv_key)
        
        # Protect with password
        blob = crypto_lib.protect_private_key_with_password(
            priv_pem, 
            self.test_password
        )
        
        # Verify blob structure
        self.assertGreater(len(blob), 50)
        
        # Unprotect
        recovered_pem = crypto_lib.unprotect_private_key_blob(
            blob, 
            self.test_password
        )
        
        self.assertEqual(recovered_pem, priv_pem)
        
        # Load the recovered key
        recovered_key = crypto_lib.load_private_pem(recovered_pem)
        self.assertEqual(recovered_key.private_numbers(),
                        priv_key.private_numbers())
    
    def test_protect_wrong_password(self):
        """Test that wrong password raises InvalidTag."""
        priv_key = crypto_lib.generate_rsa_keypair()
        priv_pem = crypto_lib.export_private_pem(priv_key)
        
        blob = crypto_lib.protect_private_key_with_password(
            priv_pem, 
            self.test_password
        )
        
        wrong_password = b"wrong_password"
        
        with self.assertRaises(Exception) as context:
            crypto_lib.unprotect_private_key_blob(blob, wrong_password)
    
    def test_rsa_wrap_unwrap(self):
        """Test RSA-OAEP key wrapping."""
        # Generate key pair
        priv_key = crypto_lib.generate_rsa_keypair()
        pub_pem = crypto_lib.export_public_pem(priv_key.public_key())
        priv_pem = crypto_lib.export_private_pem(priv_key)
        
        # Wrap a symmetric key
        sym_key = os.urandom(32)
        wrapped = crypto_lib.rsa_wrap_key(pub_pem, sym_key)
        
        # Should be RSA key size
        self.assertEqual(len(wrapped), crypto_lib.RSA_KEY_SIZE // 8)
        
        # Unwrap
        unwrapped = crypto_lib.rsa_unwrap_key(priv_pem, wrapped)
        self.assertEqual(unwrapped, sym_key)
    
    def test_rsa_wrap_large_key_fails(self):
        """Test that wrapping too large key fails."""
        priv_key = crypto_lib.generate_rsa_keypair()
        pub_pem = crypto_lib.export_public_pem(priv_key.public_key())
        
        # RSA-2048 can wrap up to 190 bytes with OAEP-SHA256
        too_large_key = os.urandom(300)  # Too large
        
        with self.assertRaises(Exception) as context:
            crypto_lib.rsa_wrap_key(pub_pem, too_large_key)
    
    def test_save_load_protected_key_file(self):
        """Test file-based protected key operations."""
        with tempfile.NamedTemporaryFile(delete=False) as tmp:
            tmp_path = tmp.name
        
        try:
            # Create test private key
            priv_key = crypto_lib.generate_rsa_keypair()
            priv_pem = crypto_lib.export_private_pem(priv_key)
            
            # Save protected key
            crypto_lib.save_protected_private_key_file(
                tmp_path,
                priv_pem,
                self.test_password
            )
            
            # Verify file exists
            self.assertTrue(os.path.exists(tmp_path))
            
            # Load and verify
            loaded_pem = crypto_lib.load_protected_private_key_file(
                tmp_path,
                self.test_password
            )
            
            self.assertEqual(loaded_pem, priv_pem)
            
            # Load with wrong password should fail
            with self.assertRaises(Exception) as context:
                crypto_lib.load_protected_private_key_file(
                    tmp_path,
                    b"wrong_password"
                )
        
        finally:
            if os.path.exists(tmp_path):
                os.unlink(tmp_path)
    
    def test_aes_key_sizes(self):
        """Test AES-GCM with different key sizes."""
        # 128-bit key
        key128 = os.urandom(16)
        nonce, ciphertext = crypto_lib.aesgcm_encrypt_bytes(
            key128, 
            self.test_plaintext
        )
        decrypted = crypto_lib.aesgcm_decrypt_bytes(
            key128, 
            nonce, 
            ciphertext
        )
        self.assertEqual(decrypted, self.test_plaintext)
        
        # 192-bit key
        key192 = os.urandom(24)
        nonce, ciphertext = crypto_lib.aesgcm_encrypt_bytes(
            key192, 
            self.test_plaintext
        )
        decrypted = crypto_lib.aesgcm_decrypt_bytes(
            key192, 
            nonce, 
            ciphertext
        )
        self.assertEqual(decrypted, self.test_plaintext)
        
        # Invalid key size
        invalid_key = os.urandom(17)
        with self.assertRaises(ValueError) as context:
            crypto_lib.aesgcm_encrypt_bytes(invalid_key, self.test_plaintext)
    
    def test_pbkdf2_iterations(self):
        """Test PBKDF2 with custom iterations."""
        priv_key = crypto_lib.generate_rsa_keypair()
        priv_pem = crypto_lib.export_private_pem(priv_key)
        
        # Low iterations (for speed)
        blob = crypto_lib.protect_private_key_with_password(
            priv_pem, 
            self.test_password,
            iterations=1000
        )
        
        recovered = crypto_lib.unprotect_private_key_blob(
            blob, 
            self.test_password
        )
        
        self.assertEqual(recovered, priv_pem)


if __name__ == '__main__':
    unittest.main(verbosity=2)