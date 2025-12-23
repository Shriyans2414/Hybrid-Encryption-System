"""
cli.py
Command-line interface for the Hybrid File Encryption project.
Updated for v2 (AES-GCM only).
"""

from __future__ import annotations
import argparse
import sys
import os
from getpass import getpass
from typing import Optional

# Import package modules
try:
    from . import key_mgmt, stream_encrypt, packer
except Exception:
    pkg_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    if pkg_root not in sys.path:
        sys.path.insert(0, pkg_root)
    import key_mgmt 
    import stream_encrypt  
    import packer 


def cmd_gen_keys(args: argparse.Namespace) -> int:
    outdir = args.out
    name = args.name
    protect = args.protect
    iterations = args.iterations

    if protect:
        pw1 = getpass("Enter password to protect private key: ")
        pw2 = getpass("Confirm password: ")
        if pw1 != pw2:
            print("Passwords do not match. Aborting.", file=sys.stderr)
            return 2
        password = pw1
    else:
        password = None

    try:
        paths = key_mgmt.gen_keys(outdir, name, password=password, 
                                 iterations=iterations)
    except Exception as e:
        print(f"Key generation failed: {e}", file=sys.stderr)
        return 3

    print("Keys generated successfully:")
    print("  Public : ", paths["public"])
    print("  Private: ", paths["private"])
    return 0


def cmd_encrypt(args: argparse.Namespace) -> int:
    pub = args.pub
    infile = args.infile
    outfile = args.outfile
    chunk_size = args.chunk_size
    use_tqdm = not args.no_progress

    if not os.path.isfile(pub):
        print(f"Public key file not found: {pub}", file=sys.stderr)
        return 2
    if not os.path.isfile(infile):
        print(f"Input file not found: {infile}", file=sys.stderr)
        return 2

    try:
        stream_encrypt.encrypt_file_streaming(
            pub, infile, outfile, 
            chunk_size=chunk_size, 
            use_tqdm=use_tqdm
        )
    except Exception as e:
        print(f"Encryption failed: {e}", file=sys.stderr)
        return 3

    print(f"Encryption succeeded. Output: {outfile}")
    return 0


def cmd_decrypt(args: argparse.Namespace) -> int:
    priv = args.priv
    infile = args.infile
    outfile = args.outfile
    use_tqdm = not args.no_progress

    if not os.path.isfile(priv):
        print(f"Private key file not found: {priv}", file=sys.stderr)
        return 2
    if not os.path.isfile(infile):
        print(f"Input file not found: {infile}", file=sys.stderr)
        return 2

    # Detect if private key is protected
    password: Optional[str] = None
    try:
        with open(priv, "rb") as f:
            data = f.read(100)  # Read first 100 bytes for detection
        
        if key_mgmt._looks_like_blob(data):
            password = getpass("Enter password to unlock private key: ")
    except Exception:
        # If detection fails, ask anyway
        password = getpass("Enter password to unlock private key (if any, else press Enter): ")
        if password == "":
            password = None

    try:
        stream_encrypt.decrypt_file_streaming(
            priv, password, infile, outfile, 
            use_tqdm=use_tqdm
        )
    except Exception as e:
        print(f"Decryption failed: {e}", file=sys.stderr)
        return 3

    print(f"Decryption succeeded. Output: {outfile}")
    return 0


def cmd_info(args: argparse.Namespace) -> int:
    infile = args.infile
    if not os.path.isfile(infile):
        print(f"File not found: {infile}", file=sys.stderr)
        return 2

    try:
        with open(infile, "rb") as f:
            header = packer.read_header(f)
    except Exception as e:
        print(f"Failed to read header: {e}", file=sys.stderr)
        return 3

    mode = header.get("mode")
    mode_str = {
        packer.MODE_AES_GCM: "AES-GCM",
    }.get(mode, f"Unknown({mode})")
    
    wrapped_len = len(header.get("wrapped_key", b""))
    base_nonce = header.get("base_nonce", b"")
    chunk_size = header.get("chunk_size", 0)

    print(f"File: {infile}")
    print(f"  Magic     : {header.get('magic')}")
    print(f"  Version   : {header.get('version')}")
    print(f"  Mode      : {mode_str} ({mode})")
    print(f"  Wrapped key: {wrapped_len} bytes")
    print(f"  Base nonce : {len(base_nonce)} bytes")
    if len(base_nonce):
        print(f"  Base nonce (hex): {base_nonce.hex()[:16]}...")
    print(f"  Chunk size : {chunk_size} bytes ({'single-shot' if chunk_size==0 else 'streaming'})")

    # Count chunks
    count = 0
    try:
        with open(infile, "rb") as f:
            _ = packer.read_header(f)
            for _ in packer.iter_chunks(f):
                count += 1
    except Exception as e:
        print(f"  Chunk count: (failed to read: {e})")
    else:
        print(f"  Chunk count: {count}")

    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="hybrid-encrypt",
        description="Hybrid file encryption CLI (v2 - AES-GCM only)"
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # gen-keys
    p_gen = sub.add_parser("gen-keys", help="Generate RSA keypair")
    p_gen.add_argument("--out", "-o", default="keys", 
                      help="Output directory for keys")
    p_gen.add_argument("--name", "-n", default="alice", 
                      help="Base name for key files")
    p_gen.add_argument("--protect", action="store_true",
                      help="Protect private key with password (recommended)")
    p_gen.add_argument("--iterations", type=int, 
                      default=key_mgmt.crypto_lib.PBKDF2_ITERATIONS,
                      help="PBKDF2 iterations when protecting private key")

    # encrypt
    p_enc = sub.add_parser("encrypt", help="Encrypt a file for recipient")
    p_enc.add_argument("--pub", required=True, 
                      help="Recipient public key PEM path")
    p_enc.add_argument("--in", dest="infile", required=True,
                      help="Input plaintext file")
    p_enc.add_argument("--out", dest="outfile", required=True,
                      help="Output encrypted file")
    p_enc.add_argument("--chunk-size", type=int, 
                      default=stream_encrypt.DEFAULT_CHUNK_SIZE,
                      help="Chunk size in bytes (0 = single-shot)")
    p_enc.add_argument("--no-progress", action="store_true",
                      help="Disable progress bar")

    # decrypt
    p_dec = sub.add_parser("decrypt", help="Decrypt a file")
    p_dec.add_argument("--priv", required=True,
                      help="Private key path (protected blob or raw PEM)")
    p_dec.add_argument("--in", dest="infile", required=True,
                      help="Input encrypted file")
    p_dec.add_argument("--out", dest="outfile", required=True,
                      help="Output plaintext file")
    p_dec.add_argument("--no-progress", action="store_true",
                      help="Disable progress bar")

    # info
    p_info = sub.add_parser("info", 
                           help="Show header information about an encrypted file")
    p_info.add_argument("--in", dest="infile", required=True,
                       help="Encrypted input file")

    return parser


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "gen-keys":
        return cmd_gen_keys(args)
    elif args.command == "encrypt":
        return cmd_encrypt(args)
    elif args.command == "decrypt":
        return cmd_decrypt(args)
    elif args.command == "info":
        return cmd_info(args)
    else:
        parser.print_help()
        return 1


if __name__ == "__main__":
    raise SystemExit(main())