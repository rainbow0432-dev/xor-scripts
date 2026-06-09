#!/usr/bin/env python3
"""XOR encryption with CRC-32 feedback.

Maintains a running CRC-32 value that influences each XOR key byte. The CRC
is initialized from key bytes and updated with each ciphertext byte, creating
a dependency chain across the entire stream.

Usage:
    python 08_crc_feedback_xor.py encrypt <input> <output> --key <hex_key>
    python 08_crc_feedback_xor.py decrypt <input> <output> --key <hex_key>
"""

import argparse
import os
import struct
import sys


MIN_KEY_LEN = 4

_CRC_TABLE = [0] * 256
for _i in range(256):
    _c = _i
    for _ in range(8):
        if _c & 1:
            _c = 0xEDB88320 ^ (_c >> 1)
        else:
            _c >>= 1
    _CRC_TABLE[_i] = _c


def _crc32_update(crc: int, byte: int) -> int:
    return _CRC_TABLE[(crc ^ byte) & 0xFF] ^ (crc >> 8)


def _parse_key(hex_key: str) -> bytes:
    return bytes.fromhex(hex_key)


def _init_crc(key: bytes) -> int:
    seed_bytes = (key[:4] * 2)[:4]
    return struct.unpack(">I", seed_bytes)[0] | 0xFFFFFFFF


def encrypt(data: bytes, key: bytes, **_kwargs) -> bytes:
    """Encrypt data using CRC-32 feedback XOR."""
    if len(key) < MIN_KEY_LEN:
        raise ValueError(f"Key must be at least {MIN_KEY_LEN} bytes")

    crc = _init_crc(key)
    key_len = len(key)
    result = bytearray(len(data))

    for i in range(len(data)):
        key_byte = key[i % key_len] ^ (crc & 0xFF)
        cipher_byte = data[i] ^ key_byte
        result[i] = cipher_byte
        crc = _crc32_update(crc, cipher_byte)

    return bytes(result)


def decrypt(data: bytes, key: bytes, **_kwargs) -> bytes:
    """Decrypt data using CRC-32 feedback XOR."""
    if len(key) < MIN_KEY_LEN:
        raise ValueError(f"Key must be at least {MIN_KEY_LEN} bytes")

    crc = _init_crc(key)
    key_len = len(key)
    result = bytearray(len(data))

    for i in range(len(data)):
        key_byte = key[i % key_len] ^ (crc & 0xFF)
        result[i] = data[i] ^ key_byte
        # Update CRC with ciphertext byte (data[i] IS ciphertext during decrypt)
        crc = _crc32_update(crc, data[i])

    return bytes(result)


def main():
    parser = argparse.ArgumentParser(description="CRC Feedback XOR encryption")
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
