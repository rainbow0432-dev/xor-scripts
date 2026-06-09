#!/usr/bin/env python3
"""XOR encryption using an LFSR (Linear Feedback Shift Register) keystream.

A maximal-length LFSR with configurable tap polynomial generates a pseudo-random
keystream. Each clock cycle shifts the register and XORs the tapped bits to produce
the feedback bit. 8 cycles produce one keystream byte which is XORed with the
plaintext byte.

Usage:
    python 01_lfsr_keystream_xor.py encrypt <input> <output> --key <hex_key>
    python 01_lfsr_keystream_xor.py decrypt <input> <output> --key <hex_key>

    Options:
        --taps <int,int,...>  Tap positions (default: 32,22,2,1)
        --register-size <int> LFSR bit width (default: 32)
"""

import argparse
import os
import sys


MIN_KEY_LEN = 4


def _parse_key(hex_key: str) -> bytes:
    return bytes.fromhex(hex_key)


def _init_lfsr(key: bytes, register_size: int) -> int:
    """Initialize LFSR state from key bytes."""
    state = 0
    for i in range(register_size // 8):
        byte_val = key[i % len(key)]
        state |= byte_val << (i * 8)
    if state == 0:
        state = 1
    return state


def _lfsr_clock(state: int, taps: list[int], register_size: int) -> tuple[int, int]:
    """Clock the LFSR once. Returns (new_state, output_bit)."""
    feedback = 0
    for t in taps:
        feedback ^= (state >> (t - 1)) & 1
    output_bit = state & 1
    state = (state >> 1) | (feedback << (register_size - 1))
    return state, output_bit


def _generate_keystream(length: int, key: bytes, taps: list[int],
                        register_size: int) -> bytes:
    """Generate LFSR keystream of given length."""
    state = _init_lfsr(key, register_size)
    result = bytearray(length)
    for i in range(length):
        byte_val = 0
        for bit in range(8):
            state, out_bit = _lfsr_clock(state, taps, register_size)
            byte_val |= (out_bit << bit)
        result[i] = byte_val
    return bytes(result)


def encrypt(data: bytes, key: bytes, taps: list[int] | None = None,
            register_size: int = 32, **_kwargs) -> bytes:
    """Encrypt data using LFSR keystream XOR."""
    if len(key) < MIN_KEY_LEN:
        raise ValueError(f"Key must be at least {MIN_KEY_LEN} bytes")
    if taps is None:
        taps = [32, 22, 2, 1]
    keystream = _generate_keystream(len(data), key, taps, register_size)
    return bytes(a ^ b for a, b in zip(data, keystream))


def decrypt(data: bytes, key: bytes, taps: list[int] | None = None,
            register_size: int = 32, **_kwargs) -> bytes:
    """Decrypt data using LFSR keystream XOR (symmetric operation)."""
    return encrypt(data, key, taps=taps, register_size=register_size)


def main():
    parser = argparse.ArgumentParser(description="LFSR Keystream XOR encryption")
    parser.add_argument("mode", choices=["encrypt", "decrypt"])
    parser.add_argument("input", help="Input file path")
    parser.add_argument("output", help="Output file path")
    parser.add_argument("--key", required=True, help="Hex-encoded encryption key")
    parser.add_argument("--taps", default="32,22,2,1",
                        help="Comma-separated tap positions (default: 32,22,2,1)")
    parser.add_argument("--register-size", type=int, default=32,
                        help="LFSR register size in bits (default: 32)")
    args = parser.parse_args()

    key = _parse_key(args.key)
    taps = [int(t.strip()) for t in args.taps.split(",")]

    if not os.path.isfile(args.input):
        print(f"Error: input file not found: {args.input}", file=sys.stderr)
        sys.exit(1)
    if os.path.exists(args.output):
        print(f"Error: output file already exists: {args.output}", file=sys.stderr)
        sys.exit(1)

    with open(args.input, "rb") as f:
        data = f.read()

    result = encrypt(data, key, taps=taps, register_size=args.register_size)

    with open(args.output, "wb") as f:
        f.write(result)


if __name__ == "__main__":
    main()
