#!/usr/bin/env python3
"""XOR encryption using Output Feedback (OFB) mode.

Similar to CFB but feedback comes from the transformation output, not ciphertext.
Generates a keystream independent of plaintext. The state block is transformed
(rotation + XOR with key + byte swap) and the output feeds back as the next input.

Usage:
    python 03_ofb_feedback_xor.py encrypt <input> <output> --key <hex_key>
    python 03_ofb_feedback_xor.py decrypt <input> <output> --key <hex_key>
"""

import argparse
import os
import sys


MIN_KEY_LEN = 4


def _parse_key(hex_key: str) -> bytes:
    return bytes.fromhex(hex_key)


def _rotate_left(data: bytearray, n: int) -> bytearray:
    """Rotate bytearray left by n bits."""
    if not data:
        return data
    n = n % (len(data) * 8)
    if n == 0:
        return data
    byte_shift = n // 8
    bit_shift = n % 8
    result = bytearray(len(data))
    for i in range(len(data)):
        src = (i + byte_shift) % len(data)
        src_next = (i + byte_shift + 1) % len(data)
        result[i] = ((data[src] << bit_shift) | (data[src_next] >> (8 - bit_shift))) & 0xFF
    return result


def _transform_state(state: bytearray, key: bytes) -> bytearray:
    """Transform state block: rotate left by 5 bits + XOR with key + byte swap pairs."""
    state = _rotate_left(state, 5)
    for i in range(len(state)):
        state[i] ^= key[i % len(key)]
    for i in range(0, len(state) - 1, 2):
        state[i], state[i + 1] = state[i + 1], state[i]
    return state


def encrypt(data: bytes, key: bytes, block_size: int = 8, **_kwargs) -> bytes:
    """Encrypt data using OFB-mode XOR."""
    if len(key) < MIN_KEY_LEN:
        raise ValueError(f"Key must be at least {MIN_KEY_LEN} bytes")

    state = bytearray(block_size)
    for i in range(block_size):
        state[i] = key[i % len(key)]

    result = bytearray(len(data))
    for i in range(len(data)):
        state = _transform_state(state, key)
        keystream_byte = state[0]
        result[i] = data[i] ^ keystream_byte

    return bytes(result)


def decrypt(data: bytes, key: bytes, block_size: int = 8, **_kwargs) -> bytes:
    """Decrypt data using OFB-mode XOR (symmetric — same keystream)."""
    return encrypt(data, key, block_size=block_size)


def main():
    parser = argparse.ArgumentParser(description="OFB Feedback XOR encryption")
    parser.add_argument("mode", choices=["encrypt", "decrypt"])
    parser.add_argument("input", help="Input file path")
    parser.add_argument("output", help="Output file path")
    parser.add_argument("--key", required=True, help="Hex-encoded key")
    parser.add_argument("--block-size", type=int, default=8,
                        help="State block size in bytes (default: 8)")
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
        result = encrypt(data, key, block_size=args.block_size)
    else:
        result = decrypt(data, key, block_size=args.block_size)

    with open(args.output, "wb") as f:
        f.write(result)


if __name__ == "__main__":
    main()
