#!/usr/bin/env python3
"""
Integration tests for the complete hybrid encryption system.
Tests CLI, GUI components, and end-to-end workflows.
"""

import unittest
import os
import sys
import tempfile
import subprocess
import json
from pathlib import Path

# Add src to path for imports
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'src'))

from hybrid_encrypt import cli, gui_app, key_mgmt, stream_encrypt, packer


class TestIntegration(unittest.TestCase):
    """Integration tests for the complete system."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.temp_dir = tempfile.mkdtemp()
        self.key_dir = os.path.join(self.temp_dir, "keys")
        os.makedirs(self.key_dir, exist_ok=True)
        
        # Create test files
        self.create_test_files()
    
    def tearDown(self):
        """Clean up test fixtures."""
        import shutil
        if os.path.exists(self.temp_dir):
            shutil.rmtree(self.temp_dir)
    
    def create_test_files(self):
        """Create test files."""
        # Text file
        self.text_file = os.path.join(self.temp_dir, "document.txt")
        text_content = """This is a test document for hybrid encryption.
It contains multiple lines and various characters: !@#$%^&*()
The quick brown fox jumps over the lazy dog.
1234567890
End of document."""
        
        with open(self.text_file, "w") as f:
            f.write(text_content)
        
        # Binary file
        self.binary_file = os.path.join(self.temp_dir, "data.bin")
        binary_data = os.urandom(1024 * 10)  # 10KB
        with open(self.binary_file, "wb") as f:
            f.write(binary_data)
    
    def test_cli_key_generation(self):
        """Test CLI key generation."""
        # Run CLI command
        result = subprocess.run(
            [
                sys.executable, "-m", "hybrid_encrypt.cli",
                "gen-keys",
                "--out", self.key_dir,
                "--name", "testuser",
                "--protect"
            ],
            input="testpass\ntestpass\n",  # Password input
            text=True,
            capture_output=True
        )
        
        # Check success
        self.assertEqual(result.returncode, 0)
        self.assertIn("Keys generated successfully", result.stdout)
        
        # Check files were created
        pub_key = os.path.join(self.key_dir, "testuser_pub.pem")
        priv_key = os.path.join(self.key_dir, "testuser_priv.blob")
        
        self.assertTrue(os.path.exists(pub_key))
        self.assertTrue(os.path.exists(priv_key))
    
    def test_cli_encrypt_decrypt(self):
        """Test CLI encrypt/decrypt workflow."""
        # First generate keys
        key_result = subprocess.run(
            [
                sys.executable, "-m", "hybrid_encrypt.cli",
                "gen-keys",
                "--out", self.key_dir,
                "--name", "alice"
            ],
            capture_output=True,
            text=True
        )
        
        pub_key = os.path.join(self.key_dir, "alice_pub.pem")
        priv_key = os.path.join(self.key_dir, "alice_priv.pem")  # Unprotected
        
        # Encrypt
        encrypted = os.path.join(self.temp_dir, "document.enc")
        encrypt_result = subprocess.run(
            [
                sys.executable, "-m", "hybrid_encrypt.cli",
                "encrypt",
                "--pub", pub_key,
                "--in", self.text_file,
                "--out", encrypted,
                "--no-progress"
            ],
            capture_output=True,
            text=True
        )
        
        self.assertEqual(encrypt_result.returncode, 0)
        self.assertIn("Encryption succeeded", encrypt_result.stdout)
        self.assertTrue(os.path.exists(encrypted))
        
        # Decrypt
        decrypted = os.path.join(self.temp_dir, "document_decrypted.txt")
        decrypt_result = subprocess.run(
            [
                sys.executable, "-m", "hybrid_encrypt.cli",
                "decrypt",
                "--priv", priv_key,
                "--in", encrypted,
                "--out", decrypted,
                "--no-progress"
            ],
            capture_output=True,
            text=True
        )
        
        self.assertEqual(decrypt_result.returncode, 0)
        self.assertIn("Decryption succeeded", decrypt_result.stdout)
        self.assertTrue(os.path.exists(decrypted))
        
        # Compare files
        with open(self.text_file, "rb") as f:
            original = f.read()
        with open(decrypted, "rb") as f:
            restored = f.read()
        
        self.assertEqual(original, restored)
    
    def test_cli_info_command(self):
        """Test CLI info command."""
        # Generate keys and encrypt a file
        key_result = subprocess.run(
            [
                sys.executable, "-m", "hybrid_encrypt.cli",
                "gen-keys",
                "--out", self.key_dir,
                "--name", "bob"
            ],
            capture_output=True,
            text=True
        )
        
        pub_key = os.path.join(self.key_dir, "bob_pub.pem")
        encrypted = os.path.join(self.temp_dir, "info_test.enc")
        
        # Encrypt
        subprocess.run(
            [
                sys.executable, "-m", "hybrid_encrypt.cli",
                "encrypt",
                "--pub", pub_key,
                "--in", self.text_file,
                "--out", encrypted,
                "--chunk-size", "1024",
                "--no-progress"
            ],
            capture_output=True,
            text=True
        )
        
        # Get info
        info_result = subprocess.run(
            [
                sys.executable, "-m", "hybrid_encrypt.cli",
                "info",
                "--in", encrypted
            ],
            capture_output=True,
            text=True
        )
        
        self.assertEqual(info_result.returncode, 0)
        self.assertIn("File:", info_result.stdout)
        self.assertIn("Magic", info_result.stdout)
        self.assertIn("Mode", info_result.stdout)
        self.assertIn("AES-GCM", info_result.stdout)
        self.assertIn("Chunk size", info_result.stdout)
    
    def test_protected_key_cli(self):
        """Test CLI with password-protected keys."""
        # Generate protected keys
        key_result = subprocess.run(
            [
                sys.executable, "-m", "hybrid_encrypt.cli",
                "gen-keys",
                "--out", self.key_dir,
                "--name", "protected",
                "--protect"
            ],
            input="mypassword\nmypassword\n",
            text=True,
            capture_output=True
        )
        
        pub_key = os.path.join(self.key_dir, "protected_pub.pem")
        priv_key = os.path.join(self.key_dir, "protected_priv.blob")
        
        # Encrypt
        encrypted = os.path.join(self.temp_dir, "protected.enc")
        encrypt_result = subprocess.run(
            [
                sys.executable, "-m", "hybrid_encrypt.cli",
                "encrypt",
                "--pub", pub_key,
                "--in", self.text_file,
                "--out", encrypted,
                "--no-progress"
            ],
            capture_output=True,
            text=True
        )
        
        # Decrypt with correct password
        decrypted = os.path.join(self.temp_dir, "protected_decrypted.txt")
        decrypt_result = subprocess.run(
            [
                sys.executable, "-m", "hybrid_encrypt.cli",
                "decrypt",
                "--priv", priv_key,
                "--in", encrypted,
                "--out", decrypted,
                "--no-progress"
            ],
            input="mypassword\n",
            text=True,
            capture_output=True
        )
        
        self.assertEqual(decrypt_result.returncode, 0)
        
        # Compare files
        with open(self.text_file, "rb") as f:
            original = f.read()
        with open(decrypted, "rb") as f:
            restored = f.read()
        
        self.assertEqual(original, restored)
    
    def test_config_persistence(self):
        """Test GUI config file persistence."""
        config_path = os.path.expanduser("~/.hybrid_encrypt_config.json")
        
        # Backup existing config if it exists
        if os.path.exists(config_path):
            backup = config_path + ".backup"
            import shutil
            shutil.copy(config_path, backup)
        
        try:
            # Create a test config
            test_config = {
                "last_dir": "/test/path",
                "last_key_dir": "/test/keys",
                "last_chunk": 8192
            }
            
            with open(config_path, "w") as f:
                json.dump(test_config, f)
            
            # Test loading
            from hybrid_encrypt.gui_app import UIConfig
            config = UIConfig.load()
            
            self.assertEqual(config.last_dir, "/test/path")
            self.assertEqual(config.last_key_dir, "/test/keys")
            self.assertEqual(config.last_chunk, 8192)
            
            # Test saving
            config.last_dir = "/new/path"
            config.save()
            
            # Reload and verify
            with open(config_path, "r") as f:
                saved_config = json.load(f)
            
            self.assertEqual(saved_config["last_dir"], "/new/path")
        
        finally:
            # Cleanup
            if os.path.exists(config_path):
                os.unlink(config_path)
            # Restore backup if it existed
            if 'backup' in locals() and os.path.exists(backup):
                shutil.move(backup, config_path)
    
    def test_error_handling(self):
        """Test CLI error handling."""
        # Try to encrypt with non-existent key
        result = subprocess.run(
            [
                sys.executable, "-m", "hybrid_encrypt.cli",
                "encrypt",
                "--pub", "/non/existent/key.pem",
                "--in", self.text_file,
                "--out", os.path.join(self.temp_dir, "out.enc")
            ],
            capture_output=True,
            text=True
        )
        
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("not found", result.stderr.lower())
        
        # Try to decrypt with wrong key
        # First create valid encrypted file
        key_result = subprocess.run(
            [
                sys.executable, "-m", "hybrid_encrypt.cli",
                "gen-keys",
                "--out", self.key_dir,
                "--name", "user1"
            ],
            capture_output=True,
            text=True
        )
        
        pub_key = os.path.join(self.key_dir, "user1_pub.pem")
        encrypted = os.path.join(self.temp_dir, "test.enc")
        
        subprocess.run(
            [
                sys.executable, "-m", "hybrid_encrypt.cli",
                "encrypt",
                "--pub", pub_key,
                "--in", self.text_file,
                "--out", encrypted,
                "--no-progress"
            ],
            capture_output=True,
            text=True
        )
        
        # Generate another key pair
        subprocess.run(
            [
                sys.executable, "-m", "hybrid_encrypt.cli",
                "gen-keys",
                "--out", self.key_dir,
                "--name", "user2"
            ],
            capture_output=True,
            text=True
        )
        
        wrong_key = os.path.join(self.key_dir, "user2_priv.pem")
        
        # Try to decrypt with wrong key
        result = subprocess.run(
            [
                sys.executable, "-m", "hybrid_encrypt.cli",
                "decrypt",
                "--priv", wrong_key,
                "--in", encrypted,
                "--out", os.path.join(self.temp_dir, "out.txt"),
                "--no-progress"
            ],
            capture_output=True,
            text=True
        )
        
        self.assertNotEqual(result.returncode, 0)
    
    def test_performance_basic(self):
        """Basic performance test."""
        import time
        
        # Generate keys
        key_paths = key_mgmt.gen_keys(
            output_dir=self.key_dir,
            name="perf",
            password="test"
        )
        
        # Create a larger test file (100KB)
        large_file = os.path.join(self.temp_dir, "large.bin")
        large_data = os.urandom(1024 * 100)  # 100KB
        with open(large_file, "wb") as f:
            f.write(large_data)
        
        encrypted = os.path.join(self.temp_dir, "large.enc")
        decrypted = os.path.join(self.temp_dir, "large_decrypted.bin")
        
        # Time encryption
        start = time.time()
        stream_encrypt.encrypt_file_streaming(
            pub_pem_path=key_paths["public"],
            in_path=large_file,
            out_path=encrypted,
            chunk_size=65536,
            use_tqdm=False
        )
        encrypt_time = time.time() - start
        
        # Time decryption
        start = time.time()
        stream_encrypt.decrypt_file_streaming(
            priv_path=key_paths["private"],
            password="test",
            in_path=encrypted,
            out_path=decrypted,
            use_tqdm=False
        )
        decrypt_time = time.time() - start
        
        # Verify
        with open(large_file, "rb") as f:
            original = f.read()
        with open(decrypted, "rb") as f:
            restored = f.read()
        
        self.assertEqual(original, restored)
        
        # Log performance (not asserting, just informative)
        print(f"\nPerformance (100KB file):")
        print(f"  Encryption: {encrypt_time:.3f}s")
        print(f"  Decryption: {decrypt_time:.3f}s")
        print(f"  Throughput: {len(original) / encrypt_time / 1024:.1f} KB/s encrypt")
        print(f"              {len(original) / decrypt_time / 1024:.1f} KB/s decrypt")
    
    def test_cross_platform_paths(self):
        """Test handling of different path formats."""
        # Test with spaces in paths
        dir_with_spaces = os.path.join(self.temp_dir, "dir with spaces")
        os.makedirs(dir_with_spaces, exist_ok=True)
        
        file_with_spaces = os.path.join(dir_with_spaces, "my document.txt")
        with open(file_with_spaces, "w") as f:
            f.write("Test content with spaces in path")
        
        # Generate keys
        key_paths = key_mgmt.gen_keys(
            output_dir=dir_with_spaces,
            name="test",
            password=None
        )
        
        # Encrypt
        encrypted = os.path.join(dir_with_spaces, "encrypted file.enc")
        stream_encrypt.encrypt_file_streaming(
            pub_pem_path=key_paths["public"],
            in_path=file_with_spaces,
            out_path=encrypted,
            use_tqdm=False
        )
        
        # Decrypt
        decrypted = os.path.join(dir_with_spaces, "decrypted file.txt")
        stream_encrypt.decrypt_file_streaming(
            priv_path=key_paths["private"],
            password=None,
            in_path=encrypted,
            out_path=decrypted,
            use_tqdm=False
        )
        
        # Verify
        with open(file_with_spaces, "rb") as f:
            original = f.read()
        with open(decrypted, "rb") as f:
            restored = f.read()
        
        self.assertEqual(original, restored)


if __name__ == '__main__':
    unittest.main(verbosity=2)