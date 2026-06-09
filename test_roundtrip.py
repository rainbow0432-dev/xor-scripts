#!/usr/bin/env python3
"""Encrypt→decrypt roundtrip test for all 12 XOR scripts."""

import importlib.util
import os
import secrets
import subprocess
import sys
import tempfile

SCRIPTS_DIR = os.path.dirname(os.path.abspath(__file__))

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

            for p in (enc_path, dec_path):
                if os.path.exists(p):
                    os.unlink(p)

            result = subprocess.run(
                [sys.executable, script_path, "encrypt", plain_path, enc_path, "--key", key_hex],
                capture_output=True, text=True,
            )
            if result.returncode != 0:
                failures.append((script_name, f"encrypt failed: {result.stderr.strip()}"))
                print(f"  FAIL {script_name}: encrypt returned {result.returncode}")
                continue

            result = subprocess.run(
                [sys.executable, script_path, "decrypt", enc_path, dec_path, "--key", key_hex],
                capture_output=True, text=True,
            )
            if result.returncode != 0:
                failures.append((script_name, f"decrypt failed: {result.stderr.strip()}"))
                print(f"  FAIL {script_name}: decrypt returned {result.returncode}")
                continue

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
