#!/usr/bin/env python3
"""XOR encryption with position-derived keys.

Each byte position gets a unique effective XOR key derived from
key[i % key_len] XOR (hash(position_index) & 0xFF). Uses FNV-1a
for fast position hashing. Breaks repeating XOR patterns.

Usage:
    python 09_position_derived_key_xor.py encrypt <input> <output> --key <hex_key>
    python 09_position_derived_key_xor.py decrypt <input> <output> --key <hex_key>
"""

import argparse
import hashlib
import os
import sys


MIN_KEY_LEN = 4


def _parse_key(hex_key: str) -> bytes:
    return bytes.fromhex(hex_key)


def _fnv1a_32(data: bytes) -> int:
    h = 0x811C9DC5
    for b in data:
        h ^= b
        h = (h * 0x01000193) & 0xFFFFFFFF
    return h


def _sha256_trunc(data: bytes) -> int:
    return hashlib.sha256(data).digest()[0]


HASH_FUNCS = {
    "fnv1a": _fnv1a_32,
    "sha256_trunc": _sha256_trunc,
}


def encrypt(data: bytes, key: bytes, hash_algo: str = "fnv1a", **_kwargs) -> bytes:
    if len(key) < MIN_KEY_LEN:
        raise ValueError(f"Key must be at least {MIN_KEY_LEN} bytes")

    hash_func = HASH_FUNCS.get(hash_algo)
    if hash_func is None:
        raise ValueError(f"Unknown hash algorithm: {hash_algo}")

    key_len = len(key)
    result = bytearray(len(data))

    for i in range(len(data)):
        pos_hash = hash_func(i.to_bytes(4, "little"))
        effective_key = key[i % key_len] ^ (pos_hash & 0xFF)
        result[i] = data[i] ^ effective_key

    return bytes(result)


def decrypt(data: bytes, key: bytes, hash_algo: str = "fnv1a", **_kwargs) -> bytes:
    return encrypt(data, key, hash_algo=hash_algo)


def main():
    parser = argparse.ArgumentParser(description="Position-Derived Key XOR encryption")
    parser.add_argument("mode", choices=["encrypt", "decrypt"])
    parser.add_argument("input", help="Input file path")
    parser.add_argument("output", help="Output file path")
    parser.add_argument("--key", required=True, help="Hex-encoded key")
    parser.add_argument("--hash-algo", default="fnv1a", choices=["fnv1a", "sha256_trunc"])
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

    result = encrypt(data, key, hash_algo=args.hash_algo)

    with open(args.output, "wb") as f:
        f.write(result)


if __name__ == "__main__":
    main()
