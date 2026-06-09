#!/usr/bin/env python3
"""XOR encryption using Fibonacci recurrence keystream.

Generates keystream using a Fibonacci-like recurrence:
S[i] = (S[i-1] + S[i-2] + ... + S[i-depth]) mod modulus.
The keystream is XORed with key bytes before being applied to data.

Usage:
    python 11_fibonacci_keystream_xor.py encrypt <input> <output> --key <hex_key>
    python 11_fibonacci_keystream_xor.py decrypt <input> <output> --key <hex_key>
"""

import argparse
import os
import sys


MIN_KEY_LEN = 4


def _parse_key(hex_key: str) -> bytes:
    return bytes.fromhex(hex_key)


def _init_fib_state(key: bytes, depth: int) -> list[int]:
    state = []
    for i in range(depth):
        state.append(key[i % len(key)])
    return state


def encrypt(data: bytes, key: bytes, depth: int = 4, modulus: int = 256,
            **_kwargs) -> bytes:
    if len(key) < MIN_KEY_LEN:
        raise ValueError(f"Key must be at least {MIN_KEY_LEN} bytes")
    if depth < 2:
        raise ValueError("Depth must be at least 2")

    state = _init_fib_state(key, depth)
    key_len = len(key)
    result = bytearray(len(data))

    for i in range(len(data)):
        next_val = sum(state[-depth:]) % modulus
        state.append(next_val)
        keystream_byte = next_val ^ key[i % key_len]
        result[i] = data[i] ^ keystream_byte

    return bytes(result)


def decrypt(data: bytes, key: bytes, depth: int = 4, modulus: int = 256,
            **_kwargs) -> bytes:
    return encrypt(data, key, depth=depth, modulus=modulus)


def main():
    parser = argparse.ArgumentParser(description="Fibonacci Keystream XOR encryption")
    parser.add_argument("mode", choices=["encrypt", "decrypt"])
    parser.add_argument("input", help="Input file path")
    parser.add_argument("output", help="Output file path")
    parser.add_argument("--key", required=True, help="Hex-encoded key")
    parser.add_argument("--depth", type=int, default=4)
    parser.add_argument("--modulus", type=int, default=256)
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

    result = encrypt(data, key, depth=args.depth, modulus=args.modulus)

    with open(args.output, "wb") as f:
        f.write(result)


if __name__ == "__main__":
    main()
