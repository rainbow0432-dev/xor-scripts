#!/usr/bin/env python3
"""XOR encryption with key-scheduled multi-round XOR + bit rotation.

Derives N round keys from the master key via rotation and XOR. Each round:
XOR data with round key, then rotate all data bytes left by a round-dependent offset.

Usage:
    python 06_key_scheduled_multiround_xor.py encrypt <input> <output> --key <hex_key>
    python 06_key_scheduled_multiround_xor.py decrypt <input> <output> --key <hex_key>
"""

import argparse
import os
import sys


MIN_KEY_LEN = 4


def _parse_key(hex_key: str) -> bytes:
    return bytes.fromhex(hex_key)


def _rotate_byte_left(val: int, n: int) -> int:
    n = n % 8
    return ((val << n) | (val >> (8 - n))) & 0xFF


def _rotate_byte_right(val: int, n: int) -> int:
    return _rotate_byte_left(val, 8 - (n % 8))


def _derive_round_keys(key: bytes, num_rounds: int, rotation: int) -> list[bytes]:
    key_list = list(key)
    round_keys = []
    for i in range(num_rounds):
        offset = (i * rotation) % len(key_list)
        rotated = key_list[offset:] + key_list[:offset]
        round_key = bytes(b ^ (i & 0xFF) for b in rotated)
        round_keys.append(round_key)
    return round_keys


def encrypt(data: bytes, key: bytes, rounds: int = 4, rotation: int = 3,
            **_kwargs) -> bytes:
    if len(key) < MIN_KEY_LEN:
        raise ValueError(f"Key must be at least {MIN_KEY_LEN} bytes")

    round_keys = _derive_round_keys(key, rounds, rotation)
    result = bytearray(data)

    for i, rk in enumerate(round_keys):
        for j in range(len(result)):
            result[j] ^= rk[j % len(rk)]
        bit_rotate = ((i * 3 + 1) % 7) + 1
        for j in range(len(result)):
            result[j] = _rotate_byte_left(result[j], bit_rotate)

    return bytes(result)


def decrypt(data: bytes, key: bytes, rounds: int = 4, rotation: int = 3,
            **_kwargs) -> bytes:
    if len(key) < MIN_KEY_LEN:
        raise ValueError(f"Key must be at least {MIN_KEY_LEN} bytes")

    round_keys = _derive_round_keys(key, rounds, rotation)
    result = bytearray(data)

    for i in range(rounds - 1, -1, -1):
        rk = round_keys[i]
        bit_rotate = ((i * 3 + 1) % 7) + 1
        for j in range(len(result)):
            result[j] = _rotate_byte_right(result[j], bit_rotate)
        for j in range(len(result)):
            result[j] ^= rk[j % len(rk)]

    return bytes(result)


def main():
    parser = argparse.ArgumentParser(description="Key-Scheduled Multi-Round XOR encryption")
    parser.add_argument("mode", choices=["encrypt", "decrypt"])
    parser.add_argument("input", help="Input file path")
    parser.add_argument("output", help="Output file path")
    parser.add_argument("--key", required=True, help="Hex-encoded key")
    parser.add_argument("--rounds", type=int, default=4)
    parser.add_argument("--rotation", type=int, default=3)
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
        result = encrypt(data, key, rounds=args.rounds, rotation=args.rotation)
    else:
        result = decrypt(data, key, rounds=args.rounds, rotation=args.rotation)

    with open(args.output, "wb") as f:
        f.write(result)


if __name__ == "__main__":
    main()
