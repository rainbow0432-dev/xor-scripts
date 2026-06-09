#!/usr/bin/env python3
"""XOR encryption using Counter (CTR) mode.

A counter (nonce + block index) is hashed with the key to produce keystream blocks.
Each block's keystream is XORed with the corresponding plaintext block.

Usage:
    python 04_ctr_mode_xor.py encrypt <input> <output> --key <hex_key>
    python 04_ctr_mode_xor.py decrypt <input> <output> --key <hex_key>
"""

import argparse
import hashlib
import os
import struct
import sys


MIN_KEY_LEN = 4


def _parse_key(hex_key: str) -> bytes:
    return bytes.fromhex(hex_key)


def _derive_nonce(key: bytes) -> bytes:
    """Derive 8-byte nonce from key using FNV-1a hash."""
    h = 0xCBF29CE484222325
    for b in key:
        h ^= b
        h = (h * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return struct.pack(">Q", h)


def _keyed_hash(counter_block: bytes, key: bytes, output_len: int) -> bytes:
    """Hash counter block with key to produce keystream bytes."""
    h = hashlib.sha256(counter_block + key).digest()
    if output_len <= 32:
        return h[:output_len]
    result = h
    i = 1
    while len(result) < output_len:
        result += hashlib.sha256(counter_block + key + struct.pack(">I", i)).digest()
        i += 1
    return result[:output_len]


def encrypt(data: bytes, key: bytes, block_size: int = 16, nonce: bytes | None = None,
            **_kwargs) -> bytes:
    """Encrypt data using CTR-mode XOR."""
    if len(key) < MIN_KEY_LEN:
        raise ValueError(f"Key must be at least {MIN_KEY_LEN} bytes")

    if nonce is None:
        nonce = _derive_nonce(key)

    result = bytearray(len(data))

    for block_idx in range(0, len(data), block_size):
        counter_block = nonce + struct.pack(">I", block_idx // block_size)
        counter_block = counter_block[:block_size].ljust(block_size, b'\x00')

        keystream = _keyed_hash(counter_block, key, block_size)

        chunk = data[block_idx:block_idx + block_size]
        for j in range(len(chunk)):
            result[block_idx + j] = chunk[j] ^ keystream[j]

    return bytes(result)


def decrypt(data: bytes, key: bytes, block_size: int = 16, nonce: bytes | None = None,
            **_kwargs) -> bytes:
    """Decrypt data using CTR-mode XOR (symmetric operation)."""
    return encrypt(data, key, block_size=block_size, nonce=nonce)


def main():
    parser = argparse.ArgumentParser(description="CTR Mode XOR encryption")
    parser.add_argument("mode", choices=["encrypt", "decrypt"])
    parser.add_argument("input", help="Input file path")
    parser.add_argument("output", help="Output file path")
    parser.add_argument("--key", required=True, help="Hex-encoded key")
    parser.add_argument("--block-size", type=int, default=16,
                        help="Block size in bytes (default: 16)")
    parser.add_argument("--nonce", default=None,
                        help="Override nonce as hex string (optional)")
    args = parser.parse_args()

    key = _parse_key(args.key)
    nonce = bytes.fromhex(args.nonce) if args.nonce else None

    if not os.path.isfile(args.input):
        print(f"Error: input file not found: {args.input}", file=sys.stderr)
        sys.exit(1)
    if os.path.exists(args.output):
        print(f"Error: output file already exists: {args.output}", file=sys.stderr)
        sys.exit(1)

    with open(args.input, "rb") as f:
        data = f.read()

    if args.mode == "encrypt":
        result = encrypt(data, key, block_size=args.block_size, nonce=nonce)
    else:
        result = decrypt(data, key, block_size=args.block_size, nonce=nonce)

    with open(args.output, "wb") as f:
        f.write(result)


if __name__ == "__main__":
    main()
