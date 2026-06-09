#!/usr/bin/env python3
"""XOR encryption with keyed S-Box substitution.

Generates a keyed 256-byte permutation table (S-box) via Fisher-Yates shuffle
seeded from SHA-256(key). Each byte: XOR with key byte, apply S-box lookup,
XOR with next key byte. The S-box adds non-linearity.

Usage:
    python 07_sbox_substitution_xor.py encrypt <input> <output> --key <hex_key>
    python 07_sbox_substitution_xor.py decrypt <input> <output> --key <hex_key>
"""

import argparse
import hashlib
import os
import sys


MIN_KEY_LEN = 4


def _parse_key(hex_key: str) -> bytes:
    return bytes.fromhex(hex_key)


def _seeded_random(seed: bytes):
    """Simple PRNG seeded from hash, compatible with Fisher-Yates."""
    state = bytearray(seed)
    while True:
        h = hashlib.sha256(bytes(state)).digest()
        state = bytearray(h[:16])
        for b in h:
            yield b


def _generate_sbox(key: bytes) -> tuple[list[int], list[int]]:
    """Generate keyed S-box and inverse S-box via Fisher-Yates shuffle."""
    prng = _seeded_random(hashlib.sha256(key).digest())
    sbox = list(range(256))
    for i in range(255, 0, -1):
        j = next(prng) % (i + 1)
        sbox[i], sbox[j] = sbox[j], sbox[i]
    inv_sbox = [0] * 256
    for i, v in enumerate(sbox):
        inv_sbox[v] = i
    return sbox, inv_sbox


def encrypt(data: bytes, key: bytes, **_kwargs) -> bytes:
    """Encrypt data using S-box substitution + XOR."""
    if len(key) < MIN_KEY_LEN:
        raise ValueError(f"Key must be at least {MIN_KEY_LEN} bytes")

    sbox, _ = _generate_sbox(key)
    key_len = len(key)
    result = bytearray(len(data))

    for i in range(len(data)):
        xored = data[i] ^ key[i % key_len]
        substituted = sbox[xored]
        result[i] = substituted ^ key[(i + 1) % key_len]

    return bytes(result)


def decrypt(data: bytes, key: bytes, **_kwargs) -> bytes:
    """Decrypt data using inverse S-box + XOR."""
    if len(key) < MIN_KEY_LEN:
        raise ValueError(f"Key must be at least {MIN_KEY_LEN} bytes")

    _, inv_sbox = _generate_sbox(key)
    key_len = len(key)
    result = bytearray(len(data))

    for i in range(len(data)):
        xored = data[i] ^ key[(i + 1) % key_len]
        inverted = inv_sbox[xored]
        result[i] = inverted ^ key[i % key_len]

    return bytes(result)


def main():
    parser = argparse.ArgumentParser(description="S-Box Substitution XOR encryption")
    parser.add_argument("mode", choices=["encrypt", "decrypt"])
    parser.add_argument("input", help="Input file path")
    parser.add_argument("output", help="Output file path")
    parser.add_argument("--key", required=True, help="Hex-encoded key")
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
        result = encrypt(data, key)
    else:
        result = decrypt(data, key)

    with open(args.output, "wb") as f:
        f.write(result)


if __name__ == "__main__":
    main()
