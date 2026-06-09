#!/usr/bin/env python3
"""XOR encryption using Cipher Feedback (CFB) mode.

An N-byte shift register is initialized from the key. Each step transforms the
register (rotation + XOR with key), takes the MSB as keystream byte, XORs with
plaintext. The ciphertext byte feeds back into the register, creating avalanche.

Usage:
    python 02_cfb_feedback_xor.py encrypt <input> <output> --key <hex_key>
    python 02_cfb_feedback_xor.py decrypt <input> <output> --key <hex_key>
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


def _transform_register(reg: bytearray, key: bytes) -> bytearray:
    """Transform shift register: rotate + XOR with key."""
    reg = _rotate_left(reg, 3)
    for i in range(len(reg)):
        reg[i] ^= key[i % len(key)]
    return reg


def encrypt(data: bytes, key: bytes, block_size: int = 8, **_kwargs) -> bytes:
    """Encrypt data using CFB-mode XOR."""
    if len(key) < MIN_KEY_LEN:
        raise ValueError(f"Key must be at least {MIN_KEY_LEN} bytes")

    reg = bytearray(block_size)
    for i in range(block_size):
        reg[i] = key[i % len(key)]

    result = bytearray(len(data))
    for i in range(len(data)):
        reg = _transform_register(reg, key)
        keystream_byte = reg[0]
        cipher_byte = data[i] ^ keystream_byte
        result[i] = cipher_byte
        reg = reg[1:] + bytearray([cipher_byte])

    return bytes(result)


def decrypt(data: bytes, key: bytes, block_size: int = 8, **_kwargs) -> bytes:
    """Decrypt data using CFB-mode XOR."""
    if len(key) < MIN_KEY_LEN:
        raise ValueError(f"Key must be at least {MIN_KEY_LEN} bytes")

    reg = bytearray(block_size)
    for i in range(block_size):
        reg[i] = key[i % len(key)]

    result = bytearray(len(data))
    for i in range(len(data)):
        reg = _transform_register(reg, key)
        keystream_byte = reg[0]
        plain_byte = data[i] ^ keystream_byte
        result[i] = plain_byte
        # Feedback: shift left, insert CIPHERTEXT byte (data[i] is ciphertext during decrypt)
        reg = reg[1:] + bytearray([data[i]])

    return bytes(result)


def main():
    parser = argparse.ArgumentParser(description="CFB Feedback XOR encryption")
    parser.add_argument("mode", choices=["encrypt", "decrypt"])
    parser.add_argument("input", help="Input file path")
    parser.add_argument("output", help="Output file path")
    parser.add_argument("--key", required=True, help="Hex-encoded key")
    parser.add_argument("--block-size", type=int, default=8,
                        help="Shift register size in bytes (default: 8)")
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
