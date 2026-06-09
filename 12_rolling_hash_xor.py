#!/usr/bin/env python3
"""XOR encryption with rolling hash (Adler-32 style) feedback.

Maintains an Adler-32-style rolling hash over a sliding window. Each byte's
effective XOR key is influenced by the hash state, creating context-sensitive
encryption that adapts to local data patterns.

Usage:
    python 12_rolling_hash_xor.py encrypt <input> <output> --key <hex_key>
    python 12_rolling_hash_xor.py decrypt <input> <output> --key <hex_key>
"""

import argparse
import os
import sys


MIN_KEY_LEN = 4
MOD_ADLER = 65521


def _parse_key(hex_key: str) -> bytes:
    return bytes.fromhex(hex_key)


def _init_hash(key: bytes) -> tuple[int, int]:
    a = 1
    for b in key:
        a = (a + b) % MOD_ADLER
    b = 0
    for byte_val in key:
        b = (b + byte_val) % MOD_ADLER
    return a, b


def encrypt(data: bytes, key: bytes, window_size: int = 16, **_kwargs) -> bytes:
    if len(key) < MIN_KEY_LEN:
        raise ValueError(f"Key must be at least {MIN_KEY_LEN} bytes")

    hash_a, hash_b = _init_hash(key)
    key_len = len(key)
    result = bytearray(len(data))
    window = bytearray(window_size)
    win_idx = 0

    for i in range(len(data)):
        hash_byte = ((hash_a + hash_b) % 256)
        effective_key = key[i % key_len] ^ hash_byte
        cipher_byte = data[i] ^ effective_key
        result[i] = cipher_byte

        old_byte = window[win_idx]
        hash_a = (hash_a + cipher_byte - old_byte) % MOD_ADLER
        hash_b = (hash_b + hash_a - 1) % MOD_ADLER

        window[win_idx] = cipher_byte
        win_idx = (win_idx + 1) % window_size

    return bytes(result)


def decrypt(data: bytes, key: bytes, window_size: int = 16, **_kwargs) -> bytes:
    if len(key) < MIN_KEY_LEN:
        raise ValueError(f"Key must be at least {MIN_KEY_LEN} bytes")

    hash_a, hash_b = _init_hash(key)
    key_len = len(key)
    result = bytearray(len(data))
    window = bytearray(window_size)
    win_idx = 0

    for i in range(len(data)):
        hash_byte = ((hash_a + hash_b) % 256)
        effective_key = key[i % key_len] ^ hash_byte
        result[i] = data[i] ^ effective_key

        old_byte = window[win_idx]
        hash_a = (hash_a + data[i] - old_byte) % MOD_ADLER
        hash_b = (hash_b + hash_a - 1) % MOD_ADLER

        window[win_idx] = data[i]
        win_idx = (win_idx + 1) % window_size

    return bytes(result)


def main():
    parser = argparse.ArgumentParser(description="Rolling Hash XOR encryption")
    parser.add_argument("mode", choices=["encrypt", "decrypt"])
    parser.add_argument("input", help="Input file path")
    parser.add_argument("output", help="Output file path")
    parser.add_argument("--key", required=True, help="Hex-encoded key")
    parser.add_argument("--window-size", type=int, default=16)
    args = parser.parse_args()

    key = _parse_key(args.key)

    if not os.path.isfile(args.input):
        print(f"Error: input file not found: {args.input}", file=sys.stderr)
        sys.exit(1)
    if os.path.exists(args.output):
        print(f"Error: output file already exists: {args.output}", file=sys.stderr)
        sys.exit(1)

    with open(args.input, "rb") as f:
        data = f.read()

    if args.mode == "encrypt":
        result = encrypt(data, key, window_size=args.window_size)
    else:
        result = decrypt(data, key, window_size=args.window_size)

    with open(args.output, "wb") as f:
        f.write(result)


if __name__ == "__main__":
    main()
