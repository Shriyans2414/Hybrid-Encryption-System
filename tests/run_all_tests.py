#!/usr/bin/env python3
"""
Test runner for all hybrid encryption tests.
Run with: python run_all_tests.py
"""

import unittest
import sys
import os

# Add src to Python path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'src'))

def run_all_tests():
    """Discover and run all tests."""
    # Discover tests in current directory
    loader = unittest.TestLoader()
    
    # Import test modules
    from test_crypto_lib import TestCryptoLib
    from test_key_mgmt import TestKeyMgmt
    from test_packer import TestPacker
    from test_stream_encrypt import TestStreamEncrypt
    from test_integration import TestIntegration
    
    # Create test suites
    crypto_suite = loader.loadTestsFromTestCase(TestCryptoLib)
    keymgmt_suite = loader.loadTestsFromTestCase(TestKeyMgmt)
    packer_suite = loader.loadTestsFromTestCase(TestPacker)
    stream_suite = loader.loadTestsFromTestCase(TestStreamEncrypt)
    integration_suite = loader.loadTestsFromTestCase(TestIntegration)
    
    # Combine suites
    all_tests = unittest.TestSuite([
        crypto_suite,
        keymgmt_suite,
        packer_suite,
        stream_suite,
        integration_suite
    ])
    
    # Run tests
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(all_tests)
    
    # Return exit code
    return 0 if result.wasSuccessful() else 1

def run_specific_test(test_name):
    """Run a specific test by name."""
    loader = unittest.TestLoader()
    suite = unittest.TestSuite()
    
    # Map test names to test classes
    test_map = {
        'crypto': 'TestCryptoLib',
        'keymgmt': 'TestKeyMgmt',
        'packer': 'TestPacker',
        'stream': 'TestStreamEncrypt',
        'integration': 'TestIntegration',
        'all': None
    }
    
    if test_name == 'all':
        return run_all_tests()
    elif test_name in test_map:
        # Import the module
        module_name = f"test_{test_name}" if test_name != 'integration' else 'test_integration'
        module = __import__(module_name)
        
        # Get test class
        test_class = getattr(module, test_map[test_name])
        
        # Load tests
        suite = loader.loadTestsFromTestCase(test_class)
        runner = unittest.TextTestRunner(verbosity=2)
        result = runner.run(suite)
        
        return 0 if result.wasSuccessful() else 1
    else:
        print(f"Unknown test: {test_name}")
        print("Available tests: crypto, keymgmt, packer, stream, integration, all")
        return 1

if __name__ == '__main__':
    import argparse
    
    parser = argparse.ArgumentParser(description="Run hybrid encryption tests")
    parser.add_argument('--test', '-t', default='all',
                       choices=['crypto', 'keymgmt', 'packer', 'stream', 'integration', 'all'],
                       help='Test to run (default: all)')
    parser.add_argument('--list', '-l', action='store_true',
                       help='List available tests')
    
    args = parser.parse_args()
    
    if args.list:
        print("Available test suites:")
        print("  crypto      - Core cryptographic primitives")
        print("  keymgmt     - Key generation and management")
        print("  packer      - Binary format reading/writing")
        print("  stream      - File encryption/decryption")
        print("  integration - End-to-end and CLI tests")
        print("  all         - Run all tests (default)")
        sys.exit(0)
    
    # Run tests
    exit_code = run_specific_test(args.test)
    sys.exit(exit_code)