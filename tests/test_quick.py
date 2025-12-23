#!/usr/bin/env python3
"""
Quick smoke test for hybrid encryption.
Run this first to verify basic functionality.
"""

import os
import sys
import tempfile

# Add src to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'src'))

def quick_smoke_test():
    """Run a quick smoke test."""
    print("🚀 Running Hybrid Encryption Smoke Test")
    print("=" * 50)
    
    try:
        from hybrid_encrypt import crypto_lib, key_mgmt, stream_encrypt
        
        # Test 1: Basic imports
        print("✅ Imports successful")
        
        # Test 2: Crypto library
        print("Testing crypto library...")
        priv_key = crypto_lib.generate_rsa_keypair()
        pub_pem = crypto_lib.export_public_pem(priv_key.public_key())
        priv_pem = crypto_lib.export_private_pem(priv_key)
        
        # AES-GCM test
        key = os.urandom(32)
        nonce, ct = crypto_lib.aesgcm_encrypt_bytes(key, b"test")
        pt = crypto_lib.aesgcm_decrypt_bytes(key, nonce, ct)
        assert pt == b"test", "AES-GCM failed"
        print("✅ AES-GCM working")
        
        # RSA wrap test
        wrapped = crypto_lib.rsa_wrap_key(pub_pem, key)
        unwrapped = crypto_lib.rsa_unwrap_key(priv_pem, wrapped)
        assert unwrapped == key, "RSA wrap/unwrap failed"
        print("✅ RSA wrap/unwrap working")
        
        # PBKDF2 test
        blob = crypto_lib.protect_private_key_with_password(priv_pem, b"password")
        recovered = crypto_lib.unprotect_private_key_blob(blob, b"password")
        assert recovered == priv_pem, "PBKDF2 protection failed"
        print("✅ PBKDF2 key protection working")
        
        # Test 3: Key management
        print("\nTesting key management...")
        with tempfile.TemporaryDirectory() as tmpdir:
            paths = key_mgmt.gen_keys(tmpdir, "test", password="testpass")
            assert os.path.exists(paths["public"])
            assert os.path.exists(paths["private"])
            print("✅ Key generation working")
            
            # Load keys
            pub_data = key_mgmt.load_public_key(paths["public"])
            priv_data = key_mgmt.load_private_key(paths["private"], "testpass")
            assert b"PRIVATE KEY" in priv_data
            print("✅ Key loading working")
        
        # Test 4: File encryption (minimal)
        print("\nTesting file encryption...")
        with tempfile.TemporaryDirectory() as tmpdir:
            # Create test file
            test_file = os.path.join(tmpdir, "test.txt")
            with open(test_file, "wb") as f:
                f.write(b"Quick test content")
            
            # Generate keys
            key_paths = key_mgmt.gen_keys(tmpdir, "filetest", password=None)
            
            # Encrypt
            encrypted = os.path.join(tmpdir, "test.enc")
            stream_encrypt.encrypt_file_streaming(
                key_paths["public"], test_file, encrypted,
                chunk_size=1024, use_tqdm=False
            )
            
            # Decrypt
            decrypted = os.path.join(tmpdir, "test_decrypted.txt")
            stream_encrypt.decrypt_file_streaming(
                key_paths["private"], None, encrypted, decrypted,
                use_tqdm=False
            )
            
            # Verify
            with open(test_file, "rb") as f:
                original = f.read()
            with open(decrypted, "rb") as f:
                restored = f.read()
            
            assert original == restored, "File encryption/decryption failed"
            print("✅ File encryption/decryption working")
        
        print("\n" + "=" * 50)
        print("🎉 ALL SMOKE TESTS PASSED!")
        print("The hybrid encryption system is working correctly.")
        return True
        
    except Exception as e:
        print(f"\n❌ SMOKE TEST FAILED: {e}")
        import traceback
        traceback.print_exc()
        return False

if __name__ == "__main__":
    success = quick_smoke_test()
    sys.exit(0 if success else 1)