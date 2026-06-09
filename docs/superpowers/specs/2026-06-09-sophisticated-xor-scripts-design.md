# Sophisticated XOR Encryption Scripts — Design Spec

**Date:** 2026-06-09  
**Status:** Draft  
**Location:** `xor-scripts/`  

## Goal

Generate 12 standalone Python scripts, each demonstrating a distinct sophisticated XOR-based encryption technique. Each script serves dual purposes:

1. **Educational** — runnable CLI tool with clear inline documentation of the algorithm
2. **Integration-ready** — importable `encrypt()`/`decrypt()` functions for the `xor-detect` ML training pipeline

All techniques go beyond naive single-byte or simple repeating XOR, incorporating feedback modes, state machines, non-linear transforms, and diffusion structures.

## Architecture

### File Structure

```
xor-scripts/
├── 01_lfsr_keystream_xor.py
├── 02_cfb_feedback_xor.py
├── 03_ofb_feedback_xor.py
├── 04_ctr_mode_xor.py
├── 05_feistel_network_xor.py
├── 06_key_scheduled_multiround_xor.py
├── 07_sbox_substitution_xor.py
├── 08_crc_feedback_xor.py
├── 09_position_derived_key_xor.py
├── 10_multiround_diffusion_xor.py
├── 11_fibonacci_keystream_xor.py
├── 12_rolling_hash_xor.py
├── test_roundtrip.py            # Verifies encrypt→decrypt for all 12
└── docs/
    └── superpowers/
        └── specs/
            └── 2026-06-09-sophisticated-xor-scripts-design.md
```

### Script Interface Contract

Every script follows the same pattern:

```python
def encrypt(data: bytes, key: bytes, **params) -> bytes:
    """Encrypt data using this technique. Returns ciphertext."""

def decrypt(data: bytes, key: bytes, **params) -> bytes:
    """Decrypt data. Returns original plaintext."""

def main():
    """CLI: python <script>.py encrypt|decrypt <input> <output> --key <hex>"""
```

**CLI conventions:**
- Mode: `encrypt` or `decrypt` (required positional)
- Input file path (required positional)
- Output file path (required positional)
- `--key` — hex-encoded encryption key (required)
- Additional params as `--block-size`, `--rounds`, `--taps`, etc.
- Output file must not already exist (prevents accidental overwrite)
- Errors print to stderr, exit code 1

**Dependencies:** Zero external dependencies. Pure Python only (`struct`, `hashlib`, `functools`, `binascii`, `argparse`, `os`, `sys`). No `cryptography`, `numpy`, or third-party packages.

### xor-detect Integration

These scripts are standalone. Future integration into `xor-detect` would:

1. Add new `variant_type` labels in `training/xor_generator.py` (e.g., `xor_lfsr`, `xor_cfb`)
2. Import each script's `encrypt()` function
3. Generate corpus entries under new label directories

No changes to existing `xor-detect` code in this phase.

---

## Technique Catalog

### 1. LFSR Keystream XOR (`01_lfsr_keystream_xor.py`)

**Algorithm:** A maximal-length Linear Feedback Shift Register generates a pseudo-random keystream. Each clock cycle: shift register right, compute feedback bit as XOR of tapped positions, insert feedback at MSB. The output byte (collected from 8 clock cycles) is XORed with the plaintext byte.

**Key usage:** LFSR seed state initialized from key bytes (key bytes packed into register). If key is shorter than register size, key repeats to fill.

**Parameters:**
- `--taps` — tap positions (default: `32,22,2,1` for 32-bit maximal-length LFSR)
- `--register-size` — LFSR bit width (default: 32)

**Decryption:** Identical to encryption (XOR is symmetric with same keystream). Must re-initialize LFSR from key.

**Entropy signature:** Medium. Long period (2^n - 1) but periodic; autocorrelation detectable at lag equal to register size.

---

### 2. Cipher Feedback (CFB) XOR (`02_cfb_feedback_xor.py`)

**Algorithm:** Byte-oriented CFB mode. An N-byte shift register is initialized from key bytes. Each step:
1. Transform the register: rotate left by 3 bits, XOR each byte with the corresponding key byte
2. Take the MSB of the transformed register as the keystream byte
3. XOR keystream byte with plaintext byte → ciphertext byte
4. Shift register left by 1 byte, insert ciphertext byte at LSB

This creates an avalanche effect: changes in any ciphertext byte propagate forward through all subsequent bytes.

**Key usage:** Initial shift register state + XOR mixing in each transformation step.

**Parameters:**
- `--block-size` — shift register size in bytes (default: 8)

**Decryption:** Same as encryption but step 4 inserts the *ciphertext* byte (not decrypted byte) into the shift register. This is the standard CFB decryption behavior.

**Entropy signature:** High for varied plaintext. Ciphertext-dependent feedback makes statistical analysis harder.

---

### 3. Output Feedback (OFB) XOR (`03_ofb_feedback_xor.py`)

**Algorithm:** Similar to CFB but feedback comes from the transformation output, not ciphertext. Generates a keystream independent of plaintext:
1. Initialize state block from key bytes
2. Transform state: byte rotation + XOR with key
3. Output first byte as keystream byte → XOR with plaintext
4. Feed transformed state back (not ciphertext)

Because the keystream is plaintext-independent, it behaves like a synchronous stream cipher.

**Key usage:** Initial state block + key bytes mixed into each transformation round.

**Parameters:**
- `--block-size` — state block size in bytes (default: 8)

**Decryption:** Identical to encryption (same keystream reproduced from key).

**Entropy signature:** Medium-high. Keystream is deterministic given the key but structurally complex.

---

### 4. Counter Mode (CTR) XOR (`04_ctr_mode_xor.py`)

**Algorithm:** A counter (starting from a nonce derived from the key) is transformed through a keyed function to produce keystream blocks:
1. Derive 8-byte nonce from key using FNV-1a hash
2. For each block: counter = nonce + block_index
3. Keystream block = keyed_hash(counter || key)
4. XOR keystream block with plaintext block

Uses `hashlib.sha256` truncated to block size for the keyed hash. Parallelizable — each block is independent.

**Key usage:** Nonce derivation + input to keyed hash for each block.

**Parameters:**
- `--block-size` — bytes per counter block (default: 16)
- `--nonce` — override nonce as hex string (optional)

**Decryption:** Identical to encryption (same keystream from same counter sequence).

**Entropy signature:** Medium. Each block has a unique keystream, but the hash-based transformation is the only source of complexity.

---

### 5. Feistel Network XOR (`05_feistel_network_xor.py`)

**Algorithm:** Classic Feistel cipher structure operating on fixed-size blocks:
1. Split block into left (L) and right (R) halves
2. For each round i:
   - `L_new = R`
   - `R_new = L XOR f(R, round_key[i])`
3. After all rounds, swap L and R (or not, depending on convention)
4. The round function `f(x, k)` combines: byte rotation by `k & 7`, XOR with key bytes, and a small S-box lookup (fixed 16-entry table)

Decryption applies round keys in reverse order.

**Key usage:** Master key split into round keys via cyclic extension. Round key `i` = `key[(i * 4) % key_len : (i * 4 + 4) % key_len]`.

**Parameters:**
- `--rounds` — number of Feistel rounds (default: 8)
- `--block-size` — total block size in bytes, must be even (default: 8)

**Decryption:** Reverse round key order, same Feistel structure.

**Entropy signature:** High. Multiple rounds of diffusion + non-linear round function.

---

### 6. Key-Scheduled Multi-Round XOR (`06_key_scheduled_multiround_xor.py`)

**Algorithm:** Derive N round keys from the master key, then apply multiple encryption passes:
1. Key schedule: for round `i`, derive `round_key[i]` by rotating master key bytes left by `i * rotation` positions, then XOR each byte with `i`
2. For each round: XOR entire data with round key, then rotate all data bytes left by `(round * 3 + 1) % 8` bits
3. After all rounds, the data has been XORed N times with different keys and rotated N times

**Key usage:** Master key → N derived round keys via rotation + XOR schedule.

**Parameters:**
- `--rounds` — number of encryption rounds (default: 4)
- `--rotation` — byte rotation step per round (default: 3)

**Decryption:** Apply rounds in reverse order: reverse bit rotation, then XOR with round key.

**Entropy signature:** Medium-high. Each round adds complexity through both substitution (XOR) and permutation (rotation).

---

### 7. S-Box Substitution XOR (`07_sbox_substitution_xor.py`)

**Algorithm:** Generate a keyed substitution box (256-byte permutation) and apply it with XOR:
1. Generate S-box: Fisher-Yates shuffle of `[0..255]` seeded from SHA-256(key)
2. Generate inverse S-box for decryption
3. For each byte at position `i`:
   - `xored = data[i] XOR key[i % key_len]`
   - `output[i] = sbox[xored] XOR key[(i + 1) % key_len]`

The S-box adds non-linearity that plain XOR cannot achieve. This is the core building block of AES and other block ciphers.

**Key usage:** Seed for S-box generation + XOR keys before and after substitution.

**Parameters:** None beyond `--key`.

**Decryption:** Apply inverse S-box: `xored = data[i] XOR key[(i + 1) % key_len]`, then `output[i] = inv_sbox[xored] XOR key[i % key_len]`.

**Entropy signature:** High. S-box introduces strong non-linearity; output distribution approaches uniform.

---

### 8. CRC Feedback XOR (`08_crc_feedback_xor.py`)

**Algorithm:** Maintain a running CRC-32 value that influences each XOR operation:
1. Initialize CRC-32 from first 4 bytes of key (as uint32)
2. For each byte at position `i`:
   - `key_byte = key[i % key_len] XOR (crc & 0xFF)`
   - `output[i] = data[i] XOR key_byte`
   - Update CRC with `output[i]` (ciphertext byte, during both encryption and decryption)

The CRC creates a dependency chain: each byte's encryption depends on all previous bytes.

**Key usage:** Initial CRC seed (first 4 key bytes) + XOR base key.

**Parameters:** None beyond `--key`.

**Decryption:** Same structure. CRC is updated with the ciphertext byte (which is the *input* during decryption, or the *output* during encryption — they are the same ciphertext byte). This ensures the CRC state stays synchronized between encrypt and decrypt.

**Entropy signature:** Medium. CRC feedback adds mixing but CRC-32's linearity is detectable.

---

### 9. Position-Derived Key XOR (`09_position_derived_key_xor.py`)

**Algorithm:** Derive a unique XOR key byte for each position using a fast hash:
1. For each byte at position `i`:
   - `pos_hash = fnv1a_hash(i)` — FNV-1a hash of the position index
   - `effective_key = key[i % key_len] XOR (pos_hash & 0xFF)`
   - `output[i] = data[i] XOR effective_key`

Different positions get different effective keys even with the same master key. Breaks the repeating pattern that makes simple repeating XOR detectable.

**Key usage:** Base XOR key combined with position-dependent hash.

**Parameters:**
- `--hash-algo` — position hash function (default: `fnv1a`; options: `fnv1a`, `sha256_trunc`)

**Decryption:** Identical to encryption (symmetric XOR).

**Entropy signature:** Medium-high. Position-dependent keys eliminate repeating XOR patterns but the hash function leaves a detectable structure.

---

### 10. Multi-Round Diffusion XOR (`10_multiround_diffusion_xor.py`)

**Algorithm:** Multiple rounds of XOR + byte transposition for full diffusion:
1. Derive round keys from master key
2. For each round `i`:
   - XOR entire data with `round_key[i]`
   - Apply byte permutation: rearrange all bytes according to a round-dependent permutation (generated from `SHA-256(key || round_index)`)
3. After N rounds, every output byte depends on every input byte

The permutation step provides diffusion that plain XOR lacks. This is similar to how SPN (Substitution-Permutation Network) ciphers work.

**Key usage:** Round key derivation + permutation table seeding.

**Parameters:**
- `--rounds` — number of rounds (default: 3)

**Decryption:** Apply rounds in reverse: inverse permutation, then XOR with round key.

**Entropy signature:** High. Permutation + XOR creates strong mixing across rounds.

---

### 11. Fibonacci Keystream XOR (`11_fibonacci_keystream_xor.py`)

**Algorithm:** Generate keystream using a Fibonacci-like recurrence:
1. Initialize state array `S[0..depth-1]` from key bytes (cycling key to fill)
2. For each byte position `i`:
   - `S[i + depth] = sum(S[i .. i + depth - 1]) mod modulus`
   - Keystream byte = `S[i + depth] XOR key[i % key_len]`
   - `output[i] = data[i] XOR keystream_byte`
3. Keep only the last `depth` state values (sliding window)

Different from LFSR: Fibonacci recurrence uses addition modulo instead of XOR, producing different statistical properties and autocorrelation patterns.

**Key usage:** Initial state sequence + XOR mixing with keystream output.

**Parameters:**
- `--depth` — Fibonacci recurrence depth (default: 4)
- `--modulus` — modular arithmetic base (default: 256)

**Decryption:** Identical to encryption (same keystream from same initial state).

**Entropy signature:** Medium. Fibonacci sequences have detectable autocorrelation at the recurrence depth lag.

---

### 12. Rolling Hash XOR (`12_rolling_hash_xor.py`)

**Algorithm:** An Adler-32-style rolling hash over a sliding window influences each XOR key byte:
1. Initialize rolling hash from key bytes
2. For each byte at position `i`:
   - `effective_key = key[i % key_len] XOR (rolling_hash & 0xFF)`
   - `output[i] = data[i] XOR effective_key`
   - Update rolling hash: add `output[i]` to hash, subtract byte that fell out of the window

The rolling hash creates context-sensitive encryption: the same plaintext byte at different positions gets different ciphertext, and the encryption adapts to local data patterns.

**Key usage:** Initial hash seed + base XOR key.

**Parameters:**
- `--window-size` — rolling hash window in bytes (default: 16)

**Decryption:** Same structure. Rolling hash is updated with the ciphertext byte (input during decryption = output during encryption). This avoids the chicken-and-egg problem and keeps hash state synchronized.

**Entropy signature:** Variable. Adapts to input data characteristics; high for diverse inputs, lower for repetitive data.

---

## Error Handling

Every script handles errors consistently:

| Condition | Behavior |
|-----------|----------|
| Key too short (< 4 bytes) | Print error to stderr, exit 1 |
| Input file not found | Print error to stderr, exit 1 |
| Output file exists | Print error to stderr, exit 1 (prevent overwrite) |
| Invalid CLI arguments | Print usage to stderr, exit 1 |
| Invalid hex in --key | Print error to stderr, exit 1 |

## Testing

`test_roundtrip.py` at the `xor-scripts/` root verifies every script:
1. Generate a test plaintext file (random bytes, 4KB)
2. For each script: encrypt → decrypt → compare with original
3. Assert byte-for-byte equality
4. Report pass/fail per script

Run: `python test_roundtrip.py`

## Success Criteria

- 12 scripts, each self-contained, zero external dependencies
- Every script passes encrypt→decrypt roundtrip
- Consistent CLI interface across all scripts
- Each script importable as a Python module
- Code is well-commented with algorithm explanations
