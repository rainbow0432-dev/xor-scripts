#!/usr/bin/env python3
"""XOR encryption with multi-round diffusion (XOR + byte permutation).

Multiple rounds: each round XORs data with a round key, then applies a
byte permutation (rearrangement of all bytes). The permutation provides
diffusion. After N rounds, every output byte depends on every input byte.

Usage:
    python 10_multiround_diffusion_xor.py encrypt <input> <output> --key <hex_key>
    python 10_multiround_diffusion_xor.py decrypt <input> <output> --key <hex_key>
"""

import argparse
import hashlib
import os
import sys


MIN_KEY_LEN = 4


def _parse_key(hex_key: str) -> bytes:
    return bytes.fromhex(hex_key)


def _generate_permutation(length: int, seed: bytes) -> list[int]:
    prng_state = bytearray(seed)
    perm = list(range(length))
    for i in range(length - 1, 0, -1):
        prng_state = bytearray(hashlib.sha256(bytes(prng_state)).digest()[:16])
        j = int.from_bytes(prng_state[:4], "little") % (i + 1)
        perm[i], perm[j] = perm[j], perm[i]
    return perm


def _invert_permutation(perm: list[int]) -> list[int]:
    inv = [0] * len(perm)
    for i, v in enumerate(perm):
        inv[v] = i
    return inv


def _derive_round_key(key: bytes, round_idx: int) -> bytes:
    return hashlib.sha256(key + round_idx.to_bytes(4, "big")).digest()


def _xor_with_key(data: bytearray, key: bytes) -> None:
    key_len = len(key)
    for i in range(len(data)):
        data[i] ^= key[i % key_len]


def _permute(data: bytearray, perm: list[int]) -> bytearray:
    result = bytearray(len(data))
    for i, p in enumerate(perm):
        result[i] = data[p]
    return result


def _inverse_permute(data: bytearray, inv_perm: list[int]) -> bytearray:
    result = bytearray(len(data))
    for i, p in enumerate(inv_perm):
        result[i] = data[p]
    return result


def encrypt(data: bytes, key: bytes, rounds: int = 3, **_kwargs) -> bytes:
    if len(key) < MIN_KEY_LEN:
        raise ValueError(f"Key must be at least {MIN_KEY_LEN} bytes")

    result = bytearray(data)

    for r in range(rounds):
        rk = _derive_round_key(key, r)
        _xor_with_key(result, rk)
        seed = hashlib.sha256(key + r.to_bytes(4, "big")).digest()
        perm = _generate_permutation(len(result), seed)
        result = _permute(result, perm)

    return bytes(result)


def decrypt(data: bytes, key: bytes, rounds: int = 3, **_kwargs) -> bytes:
    if len(key) < MIN_KEY_LEN:
        raise ValueError(f"Key must be at least {MIN_KEY_LEN} bytes")

    result = bytearray(data)

    for r in range(rounds - 1, -1, -1):
        seed = hashlib.sha256(key + r.to_bytes(4, "big")).digest()
        perm = _generate_permutation(len(result), seed)
        inv_perm = _invert_permutation(perm)
        result = _inverse_permute(result, inv_perm)
        rk = _derive_round_key(key, r)
        _xor_with_key(result, rk)

    return bytes(result)


def main():
    parser = argparse.ArgumentParser(description="Multi-Round Diffusion XOR encryption")
    parser.add_argument("mode", choices=["encrypt", "decrypt"])
    parser.add_argument("input", help="Input file path")
    parser.add_argument("output", help="Output file path")
    parser.add_argument("--key", required=True, help="Hex-encoded key")
    parser.add_argument("--rounds", type=int, default=3)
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
        result = encrypt(data, key, rounds=args.rounds)
    else:
        result = decrypt(data, key, rounds=args.rounds)

    with open(args.output, "wb") as f:
        f.write(result)


if __name__ == "__main__":
    main()
