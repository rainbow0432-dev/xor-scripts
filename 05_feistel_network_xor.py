#!/usr/bin/env python3
"""XOR encryption using a Feistel network.

Classic Feistel cipher: split block into L/R halves, apply rounds of
L_new = R, R_new = L XOR f(R, round_key). The round function combines
byte rotation, XOR with key, and S-box substitution. Decryption reverses round keys.

Usage:
    python 05_feistel_network_xor.py encrypt <input> <output> --key <hex_key>
    python 05_feistel_network_xor.py decrypt <input> <output> --key <hex_key>
"""

import argparse
import hashlib
import os
import sys


MIN_KEY_LEN = 4
DEFAULT_ROUNDS = 8
DEFAULT_BLOCK_SIZE = 8

SBOX = [0x6, 0x4, 0xC, 0x5, 0x0, 0x7, 0x2, 0xE,
        0x1, 0xF, 0x3, 0xD, 0x8, 0xA, 0x9, 0xB]


def _parse_key(hex_key: str) -> bytes:
    return bytes.fromhex(hex_key)


def _rotate_byte_left(val: int, n: int) -> int:
    n = n % 8
    return ((val << n) | (val >> (8 - n))) & 0xFF


def _derive_round_keys(key: bytes, num_rounds: int) -> list[bytes]:
    """Derive round keys from master key using SHA-256."""
    round_keys = []
    for i in range(num_rounds):
        h = hashlib.sha256(key + i.to_bytes(4, "big")).digest()
        half_len = DEFAULT_BLOCK_SIZE // 2
        round_keys.append(h[:half_len])
    return round_keys


def _round_function(half_block: bytes, round_key: bytes) -> bytes:
    """Feistel round function: rotate + XOR + S-box substitution."""
    result = bytearray(len(half_block))
    for i in range(len(half_block)):
        rotated = _rotate_byte_left(half_block[i], round_key[i % len(round_key)] & 0x7)
        xored = rotated ^ round_key[i % len(round_key)]
        hi = SBOX[(xored >> 4) & 0xF]
        lo = SBOX[xored & 0xF]
        result[i] = (hi << 4) | lo
    return bytes(result)


def _xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def _pad_data(data: bytes, block_size: int) -> bytes:
    pad_len = block_size - (len(data) % block_size)
    if pad_len == 0:
        pad_len = block_size
    return data + bytes([pad_len] * pad_len)


def _unpad_data(data: bytes) -> bytes:
    pad_len = data[-1]
    if pad_len < 1 or pad_len > len(data):
        raise ValueError("Invalid padding")
    if data[-pad_len:] != bytes([pad_len] * pad_len):
        raise ValueError("Invalid padding")
    return data[:-pad_len]


def _feistel_process(data: bytes, round_keys: list[bytes], block_size: int) -> bytes:
    half_len = block_size // 2
    result = bytearray()

    for i in range(0, len(data), block_size):
        block = data[i:i + block_size]
        left = block[:half_len]
        right = block[half_len:block_size]

        for rk in round_keys:
            f_out = _round_function(right, rk)
            new_left = right
            right = _xor_bytes(left, f_out)
            left = new_left

        result.extend(right + left)

    return bytes(result)


def encrypt(data: bytes, key: bytes, rounds: int = DEFAULT_ROUNDS,
            block_size: int = DEFAULT_BLOCK_SIZE, **_kwargs) -> bytes:
    if len(key) < MIN_KEY_LEN:
        raise ValueError(f"Key must be at least {MIN_KEY_LEN} bytes")
    if block_size % 2 != 0:
        raise ValueError("Block size must be even")

    round_keys = _derive_round_keys(key, rounds)
    padded = _pad_data(data, block_size)
    return _feistel_process(padded, round_keys, block_size)


def decrypt(data: bytes, key: bytes, rounds: int = DEFAULT_ROUNDS,
            block_size: int = DEFAULT_BLOCK_SIZE, **_kwargs) -> bytes:
    if len(key) < MIN_KEY_LEN:
        raise ValueError(f"Key must be at least {MIN_KEY_LEN} bytes")
    if block_size % 2 != 0:
        raise ValueError("Block size must be even")

    round_keys = list(reversed(_derive_round_keys(key, rounds)))
    decrypted = _feistel_process(data, round_keys, block_size)
    return _unpad_data(decrypted)


def main():
    parser = argparse.ArgumentParser(description="Feistel Network XOR encryption")
    parser.add_argument("mode", choices=["encrypt", "decrypt"])
    parser.add_argument("input", help="Input file path")
    parser.add_argument("output", help="Output file path")
    parser.add_argument("--key", required=True, help="Hex-encoded key")
    parser.add_argument("--rounds", type=int, default=DEFAULT_ROUNDS)
    parser.add_argument("--block-size", type=int, default=DEFAULT_BLOCK_SIZE)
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
        result = encrypt(data, key, rounds=args.rounds, block_size=args.block_size)
    else:
        result = decrypt(data, key, rounds=args.rounds, block_size=args.block_size)

    with open(args.output, "wb") as f:
        f.write(result)


if __name__ == "__main__":
    main()
