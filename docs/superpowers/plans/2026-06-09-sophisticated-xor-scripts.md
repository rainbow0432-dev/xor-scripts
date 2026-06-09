# Sophisticated XOR Encryption Scripts — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Create 12 standalone Python scripts demonstrating sophisticated XOR-based encryption techniques, each with encrypt/decrypt CLI and importable functions.

**Architecture:** Each script is self-contained in `xor-scripts/` with zero external dependencies. Scripts follow a consistent CLI interface (`encrypt|decrypt <input> <output> --key <hex>`). A shared test runner verifies roundtrip correctness for all scripts.

**Tech Stack:** Python 3.11+, pure stdlib only (`struct`, `hashlib`, `argparse`, `binascii`, `os`, `sys`)

**Spec:** `xor-scripts/docs/superpowers/specs/2026-06-09-sophisticated-xor-scripts-design.md`

---

## File Structure

| File | Responsibility |
|------|---------------|
| `xor-scripts/01_lfsr_keystream_xor.py` | LFSR-generated keystream XOR |
| `xor-scripts/02_cfb_feedback_xor.py` | Cipher Feedback mode XOR |
| `xor-scripts/03_ofb_feedback_xor.py` | Output Feedback mode XOR |
| `xor-scripts/04_ctr_mode_xor.py` | Counter mode XOR |
| `xor-scripts/05_feistel_network_xor.py` | Feistel network block cipher |
| `xor-scripts/06_key_scheduled_multiround_xor.py` | Multi-round key-scheduled XOR |
| `xor-scripts/07_sbox_substitution_xor.py` | S-box + XOR substitution |
| `xor-scripts/08_crc_feedback_xor.py` | CRC-32 feedback XOR |
| `xor-scripts/09_position_derived_key_xor.py` | Position-hashed key XOR |
| `xor-scripts/10_multiround_diffusion_xor.py` | Multi-round diffusion XOR |
| `xor-scripts/11_fibonacci_keystream_xor.py` | Fibonacci recurrence keystream |
| `xor-scripts/12_rolling_hash_xor.py` | Rolling hash adaptive XOR |
| `xor-scripts/test_roundtrip.py` | Encrypt→decrypt roundtrip test for all 12 |

---

## Task 0: Test Framework

**Files:**
- Create: `xor-scripts/test_roundtrip.py`

- [ ] **Step 1: Write test_roundtrip.py**

```python
#!/usr/bin/env python3
"""Encrypt→decrypt roundtrip test for all 12 XOR scripts."""

import importlib.util
import os
import secrets
import subprocess
import sys
import tempfile

SCRIPTS_DIR = os.path.dirname(os.path.abspath(__file__))

# (filename, encrypt function args beyond data/key)
SCRIPTS = [
    ("01_lfsr_keystream_xor.py", {}),
    ("02_cfb_feedback_xor.py", {}),
    ("03_ofb_feedback_xor.py", {}),
    ("04_ctr_mode_xor.py", {}),
    ("05_feistel_network_xor.py", {}),
    ("06_key_scheduled_multiround_xor.py", {}),
    ("07_sbox_substitution_xor.py", {}),
    ("08_crc_feedback_xor.py", {}),
    ("09_position_derived_key_xor.py", {}),
    ("10_multiround_diffusion_xor.py", {}),
    ("11_fibonacci_keystream_xor.py", {}),
    ("12_rolling_hash_xor.py", {}),
]

MIN_KEY_LEN = 8


def load_module(script_name):
    """Import a script as a Python module."""
    path = os.path.join(SCRIPTS_DIR, script_name)
    spec = importlib.util.spec_from_file_location(script_name.replace(".py", ""), path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_api_roundtrip():
    """Test each script's encrypt/decrypt API functions."""
    plaintext = secrets.token_bytes(4096)
    key = secrets.token_bytes(16)
    failures = []

    for script_name, extra_args in SCRIPTS:
        try:
            mod = load_module(script_name)
        except FileNotFoundError:
            print(f"  SKIP {script_name} (not found)")
            continue
        except Exception as e:
            print(f"  ERROR importing {script_name}: {e}")
            failures.append((script_name, str(e)))
            continue

        if not hasattr(mod, "encrypt") or not hasattr(mod, "decrypt"):
            print(f"  SKIP {script_name} (no encrypt/decrypt)")
            continue

        try:
            ciphertext = mod.encrypt(plaintext, key, **extra_args)
            recovered = mod.decrypt(ciphertext, key, **extra_args)
            if recovered != plaintext:
                failures.append((script_name, "roundtrip mismatch"))
                print(f"  FAIL {script_name}: roundtrip mismatch")
            else:
                print(f"  PASS {script_name}")
        except Exception as e:
            failures.append((script_name, str(e)))
            print(f"  FAIL {script_name}: {e}")

    if failures:
        print(f"\n{len(failures)} failure(s):")
        for name, err in failures:
            print(f"  {name}: {err}")
        sys.exit(1)
    else:
        print(f"\nAll scripts passed roundtrip test.")


def test_cli_roundtrip():
    """Test each script's CLI encrypt→decrypt roundtrip."""
    plaintext = secrets.token_bytes(4096)
    key = secrets.token_bytes(16)
    key_hex = key.hex()
    failures = []

    with tempfile.TemporaryDirectory() as tmpdir:
        plain_path = os.path.join(tmpdir, "plain.bin")
        enc_path = os.path.join(tmpdir, "enc.bin")
        dec_path = os.path.join(tmpdir, "dec.bin")

        with open(plain_path, "wb") as f:
            f.write(plaintext)

        for script_name, extra_args in SCRIPTS:
            script_path = os.path.join(SCRIPTS_DIR, script_name)
            if not os.path.isfile(script_path):
                print(f"  SKIP {script_name} (not found)")
                continue

            # Remove previous outputs
            for p in (enc_path, dec_path):
                if os.path.exists(p):
                    os.unlink(p)

            # Encrypt
            result = subprocess.run(
                [sys.executable, script_path, "encrypt", plain_path, enc_path, "--key", key_hex],
                capture_output=True, text=True,
            )
            if result.returncode != 0:
                failures.append((script_name, f"encrypt failed: {result.stderr.strip()}"))
                print(f"  FAIL {script_name}: encrypt returned {result.returncode}")
                continue

            # Decrypt
            result = subprocess.run(
                [sys.executable, script_path, "decrypt", enc_path, dec_path, "--key", key_hex],
                capture_output=True, text=True,
            )
            if result.returncode != 0:
                failures.append((script_name, f"decrypt failed: {result.stderr.strip()}"))
                print(f"  FAIL {script_name}: decrypt returned {result.returncode}")
                continue

            # Compare
            with open(dec_path, "rb") as f:
                recovered = f.read()

            if recovered != plaintext:
                failures.append((script_name, "CLI roundtrip mismatch"))
                print(f"  FAIL {script_name}: CLI roundtrip mismatch")
            else:
                print(f"  PASS {script_name} (CLI)")

    if failures:
        print(f"\n{len(failures)} CLI failure(s):")
        for name, err in failures:
            print(f"  {name}: {err}")
        sys.exit(1)
    else:
        print(f"\nAll CLI roundtrips passed.")


if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else "api"
    if mode == "cli":
        test_cli_roundtrip()
    else:
        test_api_roundtrip()
```

- [ ] **Step 2: Verify test runner loads without scripts**

Run: `cd xor-scripts && python test_roundtrip.py`
Expected: All scripts report SKIP (not found yet), exit 0.

---

## Task 1: LFSR Keystream XOR

**Files:**
- Create: `xor-scripts/01_lfsr_keystream_xor.py`

**Parallelizable with:** Tasks 2-12 (all independent)

- [ ] **Step 1: Write 01_lfsr_keystream_xor.py**

```python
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
import struct
import sys


MIN_KEY_LEN = 4


def _parse_key(hex_key: str) -> bytes:
    return bytes.fromhex(hex_key)


def _init_lfsr(key: bytes, register_size: int) -> int:
    """Initialize LFSR state from key bytes. Packs key into register bits."""
    state = 0
    for i in range(register_size // 8):
        byte_val = key[i % len(key)]
        state |= byte_val << (i * 8)
    # Ensure non-zero state (all-zero is degenerate for LFSR)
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
    parser.add_argument("mode", choices=["encrypt", "decrypt"],
                        help="encrypt or decrypt")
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
```

- [ ] **Step 2: Verify roundtrip**

Run: `cd xor-scripts && python -c "
from importlib.util import spec_from_file_location, module_from_spec
import secrets
spec = spec_from_file_location('t', '01_lfsr_keystream_xor.py')
mod = module_from_spec(spec)
spec.loader.exec_module(mod)
pt = secrets.token_bytes(1024)
key = secrets.token_bytes(16)
assert mod.decrypt(mod.encrypt(pt, key), key) == pt
print('PASS: LFSR roundtrip')
"`
Expected: `PASS: LFSR roundtrip`

---

## Task 2: CFB Feedback XOR

**Files:**
- Create: `xor-scripts/02_cfb_feedback_xor.py`

**Parallelizable with:** Tasks 1, 3-12

- [ ] **Step 1: Write 02_cfb_feedback_xor.py**

```python
#!/usr/bin/env python3
"""XOR encryption using Cipher Feedback (CFB) mode.

An N-byte shift register is initialized from the key. Each step transforms the
register (rotation + XOR with key), takes the MSB as the keystream byte, XORs it
with the plaintext byte. The resulting ciphertext byte feeds back into the shift
register, creating an avalanche effect.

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

    # Initialize shift register from key (cycling to fill)
    reg = bytearray(block_size)
    for i in range(block_size):
        reg[i] = key[i % len(key)]

    result = bytearray(len(data))
    for i in range(len(data)):
        reg = _transform_register(reg, key)
        keystream_byte = reg[0]
        cipher_byte = data[i] ^ keystream_byte
        result[i] = cipher_byte
        # Feedback: shift left, insert ciphertext byte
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
        # Feedback: shift left, insert CIPHERTEXT byte (data[i] is ciphertext)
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
```

- [ ] **Step 2: Verify roundtrip**

Run: `cd xor-scripts && python -c "
from importlib.util import spec_from_file_location, module_from_spec
import secrets
spec = spec_from_file_location('t', '02_cfb_feedback_xor.py')
mod = module_from_spec(spec)
spec.loader.exec_module(mod)
pt = secrets.token_bytes(1024)
key = secrets.token_bytes(16)
assert mod.decrypt(mod.encrypt(pt, key), key) == pt
print('PASS: CFB roundtrip')
"`
Expected: `PASS: CFB roundtrip`

---

## Task 3: OFB Feedback XOR

**Files:**
- Create: `xor-scripts/03_ofb_feedback_xor.py`

**Parallelizable with:** Tasks 1-2, 4-12

- [ ] **Step 1: Write 03_ofb_feedback_xor.py**

```python
#!/usr/bin/env python3
"""XOR encryption using Output Feedback (OFB) mode.

Similar to CFB but feedback comes from the transformation output, not ciphertext.
Generates a keystream independent of plaintext. The state block is transformed
(rotation + XOR with key) and the output feeds back as the next input.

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
    # Swap adjacent byte pairs for additional mixing
    for i in range(0, len(state) - 1, 2):
        state[i], state[i + 1] = state[i + 1], state[i]
    return state


def encrypt(data: bytes, key: bytes, block_size: int = 8, **_kwargs) -> bytes:
    """Encrypt data using OFB-mode XOR."""
    if len(key) < MIN_KEY_LEN:
        raise ValueError(f"Key must be at least {MIN_KEY_LEN} bytes")

    # Initialize state from key
    state = bytearray(block_size)
    for i in range(block_size):
        state[i] = key[i % len(key)]

    result = bytearray(len(data))
    for i in range(len(data)):
        state = _transform_state(state, key)
        keystream_byte = state[0]
        result[i] = data[i] ^ keystream_byte
        # OFB: feed back the transformed state (NOT ciphertext)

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
```

- [ ] **Step 2: Verify roundtrip**

Run: `cd xor-scripts && python -c "
from importlib.util import spec_from_file_location, module_from_spec
import secrets
spec = spec_from_file_location('t', '03_ofb_feedback_xor.py')
mod = module_from_spec(spec)
spec.loader.exec_module(mod)
pt = secrets.token_bytes(1024)
key = secrets.token_bytes(16)
assert mod.decrypt(mod.encrypt(pt, key), key) == pt
print('PASS: OFB roundtrip')
"`
Expected: `PASS: OFB roundtrip`

---

## Task 4: Counter Mode (CTR) XOR

**Files:**
- Create: `xor-scripts/04_ctr_mode_xor.py`

**Parallelizable with:** Tasks 1-3, 5-12

- [ ] **Step 1: Write 04_ctr_mode_xor.py**

```python
#!/usr/bin/env python3
"""XOR encryption using Counter (CTR) mode.

A counter (nonce + block index) is hashed with the key to produce keystream blocks.
Each block's keystream is XORed with the corresponding plaintext block. Blocks are
independent and parallelizable.

Usage:
    python 04_ctr_mode_xor.py encrypt <input> <output> --key <hex_key>
    python 04_ctr_mode_xor.py decrypt <input> <output> --key <hex_key>
"""

import argparse
import hashlib
import os
import struct
import sys


MIN_KEY_LEN = 4


def _parse_key(hex_key: str) -> bytes:
    return bytes.fromhex(hex_key)


def _derive_nonce(key: bytes) -> bytes:
    """Derive 8-byte nonce from key using FNV-1a hash."""
    h = 0xCBF29CE484222325  # FNV offset basis
    for b in key:
        h ^= b
        h = (h * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return struct.pack(">Q", h)


def _keyed_hash(counter_block: bytes, key: bytes, output_len: int) -> bytes:
    """Hash counter block with key to produce keystream bytes."""
    h = hashlib.sha256(counter_block + key).digest()
    if output_len <= 32:
        return h[:output_len]
    # For block sizes > 32, concatenate multiple hashes
    result = h
    i = 1
    while len(result) < output_len:
        result += hashlib.sha256(counter_block + key + struct.pack(">I", i)).digest()
        i += 1
    return result[:output_len]


def encrypt(data: bytes, key: bytes, block_size: int = 16, nonce: bytes | None = None,
            **_kwargs) -> bytes:
    """Encrypt data using CTR-mode XOR."""
    if len(key) < MIN_KEY_LEN:
        raise ValueError(f"Key must be at least {MIN_KEY_LEN} bytes")

    if nonce is None:
        nonce = _derive_nonce(key)

    result = bytearray(len(data))

    for block_idx in range(0, len(data), block_size):
        # Counter = nonce (8 bytes) + block_index (4 bytes) + padding
        counter_block = nonce + struct.pack(">I", block_idx // block_size)
        counter_block = counter_block[:block_size].ljust(block_size, b'\x00')

        keystream = _keyed_hash(counter_block, key, block_size)

        chunk = data[block_idx:block_idx + block_size]
        for j in range(len(chunk)):
            result[block_idx + j] = chunk[j] ^ keystream[j]

    return bytes(result)


def decrypt(data: bytes, key: bytes, block_size: int = 16, nonce: bytes | None = None,
            **_kwargs) -> bytes:
    """Decrypt data using CTR-mode XOR (symmetric operation)."""
    return encrypt(data, key, block_size=block_size, nonce=nonce)


def main():
    parser = argparse.ArgumentParser(description="CTR Mode XOR encryption")
    parser.add_argument("mode", choices=["encrypt", "decrypt"])
    parser.add_argument("input", help="Input file path")
    parser.add_argument("output", help="Output file path")
    parser.add_argument("--key", required=True, help="Hex-encoded key")
    parser.add_argument("--block-size", type=int, default=16,
                        help="Block size in bytes (default: 16)")
    parser.add_argument("--nonce", default=None,
                        help="Override nonce as hex string (optional)")
    args = parser.parse_args()

    key = _parse_key(args.key)
    nonce = bytes.fromhex(args.nonce) if args.nonce else None

    if not os.path.isfile(args.input):
        print(f"Error: input file not found: {args.input}", file=sys.stderr)
        sys.exit(1)
    if os.path.exists(args.output):
        print(f"Error: output file already exists: {args.output}", file=sys.stderr)
        sys.exit(1)

    with open(args.input, "rb") as f:
        data = f.read()

    if args.mode == "encrypt":
        result = encrypt(data, key, block_size=args.block_size, nonce=nonce)
    else:
        result = decrypt(data, key, block_size=args.block_size, nonce=nonce)

    with open(args.output, "wb") as f:
        f.write(result)


if __name__ == "__main__":
    main()
```

- [ ] **Step 2: Verify roundtrip**

Run: `cd xor-scripts && python -c "
from importlib.util import spec_from_file_location, module_from_spec
import secrets
spec = spec_from_file_location('t', '04_ctr_mode_xor.py')
mod = module_from_spec(spec)
spec.loader.exec_module(mod)
pt = secrets.token_bytes(1024)
key = secrets.token_bytes(16)
assert mod.decrypt(mod.encrypt(pt, key), key) == pt
print('PASS: CTR roundtrip')
"`
Expected: `PASS: CTR roundtrip`

---

## Task 5: Feistel Network XOR

**Files:**
- Create: `xor-scripts/05_feistel_network_xor.py`

**Parallelizable with:** Tasks 1-4, 6-12

- [ ] **Step 1: Write 05_feistel_network_xor.py**

```python
#!/usr/bin/env python3
"""XOR encryption using a Feistel network.

Classic Feistel cipher structure: split block into L/R halves, apply
rounds of L_new = R, R_new = L XOR f(R, round_key). The round function
f combines byte rotation, XOR with key, and a small S-box lookup.
Decryption reverses the round key order.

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
DEFAULT_BLOCK_SIZE = 8  # must be even

# Small fixed S-box (16 entries) for the round function
SBOX = [0x6, 0x4, 0xC, 0x5, 0x0, 0x7, 0x2, 0xE,
        0x1, 0xF, 0x3, 0xD, 0x8, 0xA, 0x9, 0xB]


def _parse_key(hex_key: str) -> bytes:
    return bytes.fromhex(hex_key)


def _rotate_byte_left(val: int, n: int) -> int:
    """Rotate a single byte left by n bits."""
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
        # S-box: split byte into two nibbles, substitute each
        hi = SBOX[(xored >> 4) & 0xF]
        lo = SBOX[xored & 0xF]
        result[i] = (hi << 4) | lo
    return bytes(result)


def _xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def _pad_data(data: bytes, block_size: int) -> bytes:
    """PKCS7 padding."""
    pad_len = block_size - (len(data) % block_size)
    if pad_len == 0:
        pad_len = block_size
    return data + bytes([pad_len] * pad_len)


def _unpad_data(data: bytes) -> bytes:
    """PKCS7 unpadding."""
    pad_len = data[-1]
    if pad_len < 1 or pad_len > len(data):
        raise ValueError("Invalid padding")
    if data[-pad_len:] != bytes([pad_len] * pad_len):
        raise ValueError("Invalid padding")
    return data[:-pad_len]


def _feistel_process(data: bytes, round_keys: list[bytes],
                     block_size: int) -> bytes:
    """Apply Feistel network to data block by block."""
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

        # Final swap (Feistel convention: output = R || L)
        result.extend(right + left)

    return bytes(result)


def encrypt(data: bytes, key: bytes, rounds: int = DEFAULT_ROUNDS,
            block_size: int = DEFAULT_BLOCK_SIZE, **_kwargs) -> bytes:
    """Encrypt data using Feistel network."""
    if len(key) < MIN_KEY_LEN:
        raise ValueError(f"Key must be at least {MIN_KEY_LEN} bytes")
    if block_size % 2 != 0:
        raise ValueError("Block size must be even")

    round_keys = _derive_round_keys(key, rounds)
    padded = _pad_data(data, block_size)
    return _feistel_process(padded, round_keys, block_size)


def decrypt(data: bytes, key: bytes, rounds: int = DEFAULT_ROUNDS,
            block_size: int = DEFAULT_BLOCK_SIZE, **_kwargs) -> bytes:
    """Decrypt data using Feistel network (reverse round keys)."""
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
    parser.add_argument("--rounds", type=int, default=DEFAULT_ROUNDS,
                        help=f"Number of rounds (default: {DEFAULT_ROUNDS})")
    parser.add_argument("--block-size", type=int, default=DEFAULT_BLOCK_SIZE,
                        help=f"Block size in bytes (default: {DEFAULT_BLOCK_SIZE})")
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
```

- [ ] **Step 2: Verify roundtrip**

Run: `cd xor-scripts && python -c "
from importlib.util import spec_from_file_location, module_from_spec
import secrets
spec = spec_from_file_location('t', '05_feistel_network_xor.py')
mod = module_from_spec(spec)
spec.loader.exec_module(mod)
pt = secrets.token_bytes(1024)
key = secrets.token_bytes(16)
assert mod.decrypt(mod.encrypt(pt, key), key) == pt
print('PASS: Feistel roundtrip')
"`
Expected: `PASS: Feistel roundtrip`

---

## Task 6: Key-Scheduled Multi-Round XOR

**Files:**
- Create: `xor-scripts/06_key_scheduled_multiround_xor.py`

**Parallelizable with:** Tasks 1-5, 7-12

- [ ] **Step 1: Write 06_key_scheduled_multiround_xor.py**

```python
#!/usr/bin/env python3
"""XOR encryption with key-scheduled multi-round XOR + bit rotation.

Derives N round keys from the master key via rotation and XOR. Each round:
XOR data with round key, then rotate all data bytes left by a round-dependent
offset. Multiple passes create diffusion.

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
    """Derive round keys by rotating key bytes and XORing with round index."""
    key_list = list(key)
    round_keys = []
    for i in range(num_rounds):
        # Rotate key bytes left by (i * rotation) positions
        offset = (i * rotation) % len(key_list)
        rotated = key_list[offset:] + key_list[:offset]
        # XOR each byte with round index
        round_key = bytes(b ^ (i & 0xFF) for b in rotated)
        round_keys.append(round_key)
    return round_keys


def encrypt(data: bytes, key: bytes, rounds: int = 4, rotation: int = 3,
            **_kwargs) -> bytes:
    """Encrypt data using key-scheduled multi-round XOR."""
    if len(key) < MIN_KEY_LEN:
        raise ValueError(f"Key must be at least {MIN_KEY_LEN} bytes")

    round_keys = _derive_round_keys(key, rounds, rotation)
    result = bytearray(data)

    for i, rk in enumerate(round_keys):
        # XOR with round key
        for j in range(len(result)):
            result[j] ^= rk[j % len(rk)]
        # Rotate all bytes left by round-dependent amount
        bit_rotate = ((i * 3 + 1) % 7) + 1
        for j in range(len(result)):
            result[j] = _rotate_byte_left(result[j], bit_rotate)

    return bytes(result)


def decrypt(data: bytes, key: bytes, rounds: int = 4, rotation: int = 3,
            **_kwargs) -> bytes:
    """Decrypt data using key-scheduled multi-round XOR (reverse order)."""
    if len(key) < MIN_KEY_LEN:
        raise ValueError(f"Key must be at least {MIN_KEY_LEN} bytes")

    round_keys = _derive_round_keys(key, rounds, rotation)
    result = bytearray(data)

    for i in range(rounds - 1, -1, -1):
        rk = round_keys[i]
        # Reverse bit rotation first
        bit_rotate = ((i * 3 + 1) % 7) + 1
        for j in range(len(result)):
            result[j] = _rotate_byte_right(result[j], bit_rotate)
        # Then XOR with round key
        for j in range(len(result)):
            result[j] ^= rk[j % len(rk)]

    return bytes(result)


def main():
    parser = argparse.ArgumentParser(
        description="Key-Scheduled Multi-Round XOR encryption")
    parser.add_argument("mode", choices=["encrypt", "decrypt"])
    parser.add_argument("input", help="Input file path")
    parser.add_argument("output", help="Output file path")
    parser.add_argument("--key", required=True, help="Hex-encoded key")
    parser.add_argument("--rounds", type=int, default=4,
                        help="Number of rounds (default: 4)")
    parser.add_argument("--rotation", type=int, default=3,
                        help="Key rotation step (default: 3)")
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
```

- [ ] **Step 2: Verify roundtrip**

Run: `cd xor-scripts && python -c "
from importlib.util import spec_from_file_location, module_from_spec
import secrets
spec = spec_from_file_location('t', '06_key_scheduled_multiround_xor.py')
mod = module_from_spec(spec)
spec.loader.exec_module(mod)
pt = secrets.token_bytes(1024)
key = secrets.token_bytes(16)
assert mod.decrypt(mod.encrypt(pt, key), key) == pt
print('PASS: Key-Scheduled roundtrip')
"`
Expected: `PASS: Key-Scheduled roundtrip`

---

## Task 7: S-Box Substitution XOR

**Files:**
- Create: `xor-scripts/07_sbox_substitution_xor.py`

**Parallelizable with:** Tasks 1-6, 8-12

- [ ] **Step 1: Write 07_sbox_substitution_xor.py**

```python
#!/usr/bin/env python3
"""XOR encryption with keyed S-Box substitution.

Generates a keyed 256-byte permutation table (S-box) via Fisher-Yates shuffle
seeded from SHA-256(key). Each byte: XOR with key byte, apply S-box lookup,
XOR with next key byte. The S-box adds non-linearity that plain XOR lacks.

Usage:
    python 07_sbox_substitution_xor.py encrypt <input> <output> --key <hex_key>
    python 07_sbox_substitution_xor.py decrypt <input> <output> --key <hex_key>
"""

import argparse
import hashlib
import os
import struct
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
```

- [ ] **Step 2: Verify roundtrip**

Run: `cd xor-scripts && python -c "
from importlib.util import spec_from_file_location, module_from_spec
import secrets
spec = spec_from_file_location('t', '07_sbox_substitution_xor.py')
mod = module_from_spec(spec)
spec.loader.exec_module(mod)
pt = secrets.token_bytes(1024)
key = secrets.token_bytes(16)
assert mod.decrypt(mod.encrypt(pt, key), key) == pt
print('PASS: S-Box roundtrip')
"`
Expected: `PASS: S-Box roundtrip`

---

## Task 8: CRC Feedback XOR

**Files:**
- Create: `xor-scripts/08_crc_feedback_xor.py`

**Parallelizable with:** Tasks 1-7, 9-12

- [ ] **Step 1: Write 08_crc_feedback_xor.py**

```python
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

# CRC-32 lookup table (standard polynomial 0xEDB88320)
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
    """Initialize CRC from first 4 key bytes as uint32."""
    seed_bytes = (key[:4] * 2)[:4]  # ensure at least 4 bytes
    return struct.unpack(">I", seed_bytes)[0] | 0xFFFFFFFF  # start with all bits set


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
        # Update CRC with ciphertext byte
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
```

- [ ] **Step 2: Verify roundtrip**

Run: `cd xor-scripts && python -c "
from importlib.util import spec_from_file_location, module_from_spec
import secrets
spec = spec_from_file_location('t', '08_crc_feedback_xor.py')
mod = module_from_spec(spec)
spec.loader.exec_module(mod)
pt = secrets.token_bytes(1024)
key = secrets.token_bytes(16)
assert mod.decrypt(mod.encrypt(pt, key), key) == pt
print('PASS: CRC Feedback roundtrip')
"`
Expected: `PASS: CRC Feedback roundtrip`

---

## Task 9: Position-Derived Key XOR

**Files:**
- Create: `xor-scripts/09_position_derived_key_xor.py`

**Parallelizable with:** Tasks 1-8, 10-12

- [ ] **Step 1: Write 09_position_derived_key_xor.py**

```python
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
    """FNV-1a 32-bit hash."""
    h = 0x811C9DC5
    for b in data:
        h ^= b
        h = (h * 0x01000193) & 0xFFFFFFFF
    return h


def _sha256_trunc(data: bytes) -> int:
    """SHA-256 truncated to first byte."""
    return hashlib.sha256(data).digest()[0]


HASH_FUNCS = {
    "fnv1a": _fnv1a_32,
    "sha256_trunc": _sha256_trunc,
}


def encrypt(data: bytes, key: bytes, hash_algo: str = "fnv1a", **_kwargs) -> bytes:
    """Encrypt data using position-derived key XOR."""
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
    """Decrypt (symmetric operation)."""
    return encrypt(data, key, hash_algo=hash_algo)


def main():
    parser = argparse.ArgumentParser(
        description="Position-Derived Key XOR encryption")
    parser.add_argument("mode", choices=["encrypt", "decrypt"])
    parser.add_argument("input", help="Input file path")
    parser.add_argument("output", help="Output file path")
    parser.add_argument("--key", required=True, help="Hex-encoded key")
    parser.add_argument("--hash-algo", default="fnv1a",
                        choices=["fnv1a", "sha256_trunc"],
                        help="Position hash function (default: fnv1a)")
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
```

- [ ] **Step 2: Verify roundtrip**

Run: `cd xor-scripts && python -c "
from importlib.util import spec_from_file_location, module_from_spec
import secrets
spec = spec_from_file_location('t', '09_position_derived_key_xor.py')
mod = module_from_spec(spec)
spec.loader.exec_module(mod)
pt = secrets.token_bytes(1024)
key = secrets.token_bytes(16)
assert mod.decrypt(mod.encrypt(pt, key), key) == pt
print('PASS: Position-Derived roundtrip')
"`
Expected: `PASS: Position-Derived roundtrip`

---

## Task 10: Multi-Round Diffusion XOR

**Files:**
- Create: `xor-scripts/10_multiround_diffusion_xor.py`

**Parallelizable with:** Tasks 1-9, 11-12

- [ ] **Step 1: Write 10_multiround_diffusion_xor.py**

```python
#!/usr/bin/env python3
"""XOR encryption with multi-round diffusion (XOR + byte permutation).

Multiple rounds: each round XORs data with a round key, then applies a
byte permutation (rearrangement of all bytes). The permutation provides
diffusion — spreading influence across the entire output. After N rounds,
every output byte depends on every input byte.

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
    """Generate a permutation of [0..length-1] seeded from seed using Fisher-Yates."""
    prng_state = bytearray(seed)
    perm = list(range(length))
    for i in range(length - 1, 0, -1):
        # Generate next PRNG output
        prng_state = bytearray(hashlib.sha256(bytes(prng_state)).digest()[:16])
        j = int.from_bytes(prng_state[:4], "little") % (i + 1)
        perm[i], perm[j] = perm[j], perm[i]
    return perm


def _invert_permutation(perm: list[int]) -> list[int]:
    """Compute the inverse of a permutation."""
    inv = [0] * len(perm)
    for i, v in enumerate(perm):
        inv[v] = i
    return inv


def _derive_round_key(key: bytes, round_idx: int) -> bytes:
    """Derive a round key from master key and round index."""
    return hashlib.sha256(key + round_idx.to_bytes(4, "big")).digest()


def _xor_with_key(data: bytearray, key: bytes) -> None:
    """XOR data in-place with key (cycling)."""
    key_len = len(key)
    for i in range(len(data)):
        data[i] ^= key[i % key_len]


def _permute(data: bytearray, perm: list[int]) -> bytearray:
    """Apply permutation to data."""
    result = bytearray(len(data))
    for i, p in enumerate(perm):
        result[i] = data[p]
    return result


def _inverse_permute(data: bytearray, inv_perm: list[int]) -> bytearray:
    """Apply inverse permutation to data."""
    result = bytearray(len(data))
    for i, p in enumerate(inv_perm):
        result[i] = data[p]
    return result


def encrypt(data: bytes, key: bytes, rounds: int = 3, **_kwargs) -> bytes:
    """Encrypt data using multi-round diffusion XOR."""
    if len(key) < MIN_KEY_LEN:
        raise ValueError(f"Key must be at least {MIN_KEY_LEN} bytes")

    result = bytearray(data)

    for r in range(rounds):
        # Step 1: XOR with round key
        rk = _derive_round_key(key, r)
        _xor_with_key(result, rk)

        # Step 2: Byte permutation
        seed = hashlib.sha256(key + r.to_bytes(4, "big")).digest()
        perm = _generate_permutation(len(result), seed)
        result = _permute(result, perm)

    return bytes(result)


def decrypt(data: bytes, key: bytes, rounds: int = 3, **_kwargs) -> bytes:
    """Decrypt data using multi-round diffusion XOR (reverse rounds)."""
    if len(key) < MIN_KEY_LEN:
        raise ValueError(f"Key must be at least {MIN_KEY_LEN} bytes")

    result = bytearray(data)

    for r in range(rounds - 1, -1, -1):
        # Step 1: Inverse permutation
        seed = hashlib.sha256(key + r.to_bytes(4, "big")).digest()
        perm = _generate_permutation(len(result), seed)
        inv_perm = _invert_permutation(perm)
        result = _inverse_permute(result, inv_perm)

        # Step 2: XOR with round key
        rk = _derive_round_key(key, r)
        _xor_with_key(result, rk)

    return bytes(result)


def main():
    parser = argparse.ArgumentParser(
        description="Multi-Round Diffusion XOR encryption")
    parser.add_argument("mode", choices=["encrypt", "decrypt"])
    parser.add_argument("input", help="Input file path")
    parser.add_argument("output", help="Output file path")
    parser.add_argument("--key", required=True, help="Hex-encoded key")
    parser.add_argument("--rounds", type=int, default=3,
                        help="Number of rounds (default: 3)")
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
```

- [ ] **Step 2: Verify roundtrip**

Run: `cd xor-scripts && python -c "
from importlib.util import spec_from_file_location, module_from_spec
import secrets
spec = spec_from_file_location('t', '10_multiround_diffusion_xor.py')
mod = module_from_spec(spec)
spec.loader.exec_module(mod)
pt = secrets.token_bytes(256)
key = secrets.token_bytes(16)
assert mod.decrypt(mod.encrypt(pt, key), key) == pt
print('PASS: Multi-Round Diffusion roundtrip')
"`
Expected: `PASS: Multi-Round Diffusion roundtrip`

Note: Uses smaller plaintext (256 bytes) for faster permutation generation.

---

## Task 11: Fibonacci Keystream XOR

**Files:**
- Create: `xor-scripts/11_fibonacci_keystream_xor.py`

**Parallelizable with:** Tasks 1-10, 12

- [ ] **Step 1: Write 11_fibonacci_keystream_xor.py**

```python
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
    """Initialize Fibonacci state from key bytes (cycling key to fill)."""
    state = []
    for i in range(depth):
        state.append(key[i % len(key)])
    return state


def encrypt(data: bytes, key: bytes, depth: int = 4, modulus: int = 256,
            **_kwargs) -> bytes:
    """Encrypt data using Fibonacci keystream XOR."""
    if len(key) < MIN_KEY_LEN:
        raise ValueError(f"Key must be at least {MIN_KEY_LEN} bytes")
    if depth < 2:
        raise ValueError("Depth must be at least 2")

    state = _init_fib_state(key, depth)
    key_len = len(key)
    result = bytearray(len(data))

    for i in range(len(data)):
        # Generate next Fibonacci value
        next_val = sum(state[-depth:]) % modulus
        state.append(next_val)

        # Keystream byte = fib output XOR key
        keystream_byte = next_val ^ key[i % key_len]
        result[i] = data[i] ^ keystream_byte

    return bytes(result)


def decrypt(data: bytes, key: bytes, depth: int = 4, modulus: int = 256,
            **_kwargs) -> bytes:
    """Decrypt data using Fibonacci keystream XOR (symmetric)."""
    return encrypt(data, key, depth=depth, modulus=modulus)


def main():
    parser = argparse.ArgumentParser(
        description="Fibonacci Keystream XOR encryption")
    parser.add_argument("mode", choices=["encrypt", "decrypt"])
    parser.add_argument("input", help="Input file path")
    parser.add_argument("output", help="Output file path")
    parser.add_argument("--key", required=True, help="Hex-encoded key")
    parser.add_argument("--depth", type=int, default=4,
                        help="Fibonacci recurrence depth (default: 4)")
    parser.add_argument("--modulus", type=int, default=256,
                        help="Modular arithmetic base (default: 256)")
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
```

- [ ] **Step 2: Verify roundtrip**

Run: `cd xor-scripts && python -c "
from importlib.util import spec_from_file_location, module_from_spec
import secrets
spec = spec_from_file_location('t', '11_fibonacci_keystream_xor.py')
mod = module_from_spec(spec)
spec.loader.exec_module(mod)
pt = secrets.token_bytes(1024)
key = secrets.token_bytes(16)
assert mod.decrypt(mod.encrypt(pt, key), key) == pt
print('PASS: Fibonacci roundtrip')
"`
Expected: `PASS: Fibonacci roundtrip`

---

## Task 12: Rolling Hash XOR

**Files:**
- Create: `xor-scripts/12_rolling_hash_xor.py`

**Parallelizable with:** Tasks 1-11

- [ ] **Step 1: Write 12_rolling_hash_xor.py**

```python
#!/usr/bin/env python3
"""XOR encryption with rolling hash (Adler-32 style) feedback.

Maintains an Adler-32-style rolling hash over a sliding window. Each byte's
effective XOR key is influenced by the hash state, creating context-sensitive
encryption that adapts to local data patterns.

Usage:
    python 12_rolling_hash_xor.py encrypt <input> <output> --key <hex_key>
    python 12_rolling_hash_xor.py decrypt <input> <output> --key <hex_key>
"""

import argparse
import os
import struct
import sys


MIN_KEY_LEN = 4
MOD_ADLER = 65521


def _parse_key(hex_key: str) -> bytes:
    return bytes.fromhex(hex_key)


def _init_hash(key: bytes) -> tuple[int, int]:
    """Initialize Adler-32 style hash from key bytes."""
    a = 1
    for b in key:
        a = (a + b) % MOD_ADLER
    b = 0
    for byte_val in key:
        b = (b + byte_val) % MOD_ADLER
    return a, b


def encrypt(data: bytes, key: bytes, window_size: int = 16, **_kwargs) -> bytes:
    """Encrypt data using rolling hash XOR."""
    if len(key) < MIN_KEY_LEN:
        raise ValueError(f"Key must be at least {MIN_KEY_LEN} bytes")

    hash_a, hash_b = _init_hash(key)
    key_len = len(key)
    result = bytearray(len(data))
    window = bytearray(window_size)
    win_idx = 0

    for i in range(len(data)):
        # Effective key = base key XOR hash influence
        hash_byte = ((hash_a + hash_b) % 256)
        effective_key = key[i % key_len] ^ hash_byte
        cipher_byte = data[i] ^ effective_key
        result[i] = cipher_byte

        # Update rolling hash: add new byte, subtract oldest in window
        old_byte = window[win_idx]
        hash_a = (hash_a + cipher_byte - old_byte) % MOD_ADLER
        hash_b = (hash_b + hash_a - 1) % MOD_ADLER

        # Slide window
        window[win_idx] = cipher_byte
        win_idx = (win_idx + 1) % window_size

    return bytes(result)


def decrypt(data: bytes, key: bytes, window_size: int = 16, **_kwargs) -> bytes:
    """Decrypt data using rolling hash XOR."""
    if len(key) < MIN_KEY_LEN:
        raise ValueError(f"Key must be at least {MIN_KEY_LEN} bytes")

    hash_a, hash_b = _init_hash(key)
    key_len = len(key)
    result = bytearray(len(data))
    window = bytearray(window_size)
    win_idx = 0

    for i in range(len(data)):
        # Same effective key derivation
        hash_byte = ((hash_a + hash_b) % 256)
        effective_key = key[i % key_len] ^ hash_byte
        result[i] = data[i] ^ effective_key

        # Update rolling hash with CIPHERTEXT byte (data[i] during decryption)
        old_byte = window[win_idx]
        hash_a = (hash_a + data[i] - old_byte) % MOD_ADLER
        hash_b = (hash_b + hash_a - 1) % MOD_ADLER

        # Slide window with ciphertext byte
        window[win_idx] = data[i]
        win_idx = (win_idx + 1) % window_size

    return bytes(result)


def main():
    parser = argparse.ArgumentParser(description="Rolling Hash XOR encryption")
    parser.add_argument("mode", choices=["encrypt", "decrypt"])
    parser.add_argument("input", help="Input file path")
    parser.add_argument("output", help="Output file path")
    parser.add_argument("--key", required=True, help="Hex-encoded key")
    parser.add_argument("--window-size", type=int, default=16,
                        help="Rolling hash window size (default: 16)")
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
        result = encrypt(data, key, window_size=args.window_size)
    else:
        result = decrypt(data, key, window_size=args.window_size)

    with open(args.output, "wb") as f:
        f.write(result)


if __name__ == "__main__":
    main()
```

- [ ] **Step 2: Verify roundtrip**

Run: `cd xor-scripts && python -c "
from importlib.util import spec_from_file_location, module_from_spec
import secrets
spec = spec_from_file_location('t', '12_rolling_hash_xor.py')
mod = module_from_spec(spec)
spec.loader.exec_module(mod)
pt = secrets.token_bytes(1024)
key = secrets.token_bytes(16)
assert mod.decrypt(mod.encrypt(pt, key), key) == pt
print('PASS: Rolling Hash roundtrip')
"`
Expected: `PASS: Rolling Hash roundtrip`

---

## Task 13: Final Integration Verification

**Files:** All 12 scripts + `test_roundtrip.py`

- [ ] **Step 1: Run API roundtrip test for all scripts**

Run: `cd xor-scripts && python test_roundtrip.py api`
Expected: All 12 scripts PASS, exit code 0.

- [ ] **Step 2: Run CLI roundtrip test for all scripts**

Run: `cd xor-scripts && python test_roundtrip.py cli`
Expected: All 12 scripts PASS CLI roundtrip, exit code 0.

- [ ] **Step 3: Verify each script's CLI help**

Run: `cd xor-scripts && for f in *.py; do echo "=== $f ===" && python "$f" --help 2>&1 | head -3; done`
Expected: Each script shows its argparse help without errors.

- [ ] **Step 4: Commit all scripts**

```bash
cd xor-scripts
git add *.py docs/
git commit -m "feat: add 12 sophisticated XOR encryption scripts"
```

---

## Plan Self-Review

### 1. Spec Coverage

| Spec Requirement | Task |
|-----------------|------|
| 12 standalone scripts | Tasks 1-12 |
| Zero external deps | All tasks use only stdlib |
| Consistent CLI interface | All scripts follow encrypt/decrypt pattern |
| encrypt/decrypt functions importable | All scripts expose both |
| test_roundtrip.py | Task 0 |
| Error handling (key, file, output) | Each script's main() |
| Inline documentation | Each script's docstring |

### 2. Placeholder Scan

No TBD, TODO, or placeholder patterns found. All code blocks contain complete implementations.

### 3. Type Consistency

All `encrypt()` functions accept `(data: bytes, key: bytes, **_kwargs)` and return `bytes`. All `decrypt()` functions match. `**_kwargs` ensures forward compatibility when importing into `xor-detect`.
