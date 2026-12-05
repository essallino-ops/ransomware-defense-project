"""
ransomware_behavior_simulator.py

SAFE, REVERSIBLE simulator of ransomware *file-system behavior*, for testing
file-integrity monitoring / honeytoken detection. This is NOT ransomware:

  - It only ever touches files inside ./sandbox_target/ (created by this
    script itself with dummy content) - never anything else on your disk.
  - "Encryption" is a reversible XOR with a fixed demo key saved locally,
    not a real cryptosystem. It is meant to mimic *patterns* (mass rename,
    extension change, ransom note drop, speed of file touching) that a
    detector should pick up on - not to be an actual threat.
  - A --restore mode reverses every change.

Use this to generate realistic-looking "attack telemetry" so you can test
whether your file-integrity monitor / honeytoken system notices it, and
measure detection time - without touching real data or writing anything
irreversible.

Usage:
    python ransomware_behavior_simulator.py --run        # simulate
    python ransomware_behavior_simulator.py --restore     # undo
"""

import os
import sys
import time
import argparse

SANDBOX_DIR = os.path.join(os.path.dirname(__file__), "sandbox_target")
LOCK_EXT = ".locked"
XOR_KEY = 0x5A  # trivial, reversible - for demo pattern-matching only
RANSOM_NOTE_NAME = "README_RESTORE_FILES.txt"

DUMMY_FILE_COUNT = 15


def log(msg):
    print(f"[{time.strftime('%H:%M:%S')}] {msg}")


def setup_dummy_files():
    os.makedirs(SANDBOX_DIR, exist_ok=True)
    for i in range(DUMMY_FILE_COUNT):
        path = os.path.join(SANDBOX_DIR, f"dummy_document_{i}.txt")
        if not os.path.exists(path):
            with open(path, "w") as f:
                f.write(f"This is dummy test file #{i}. Not real data.\n" * 10)
    log(f"Prepared {DUMMY_FILE_COUNT} dummy files in {SANDBOX_DIR}")


def xor_bytes(data: bytes, key: int) -> bytes:
    return bytes(b ^ key for b in data)


def run_simulation():
    setup_dummy_files()
    log("Starting simulated mass file modification (ransomware-like pattern)...")

    touched = []
    start = time.time()

    for fname in os.listdir(SANDBOX_DIR):
        if fname == RANSOM_NOTE_NAME or fname.endswith(LOCK_EXT):
            continue
        full_path = os.path.join(SANDBOX_DIR, fname)
        if not os.path.isfile(full_path):
            continue

        with open(full_path, "rb") as f:
            data = f.read()
        scrambled = xor_bytes(data, XOR_KEY)

        new_path = full_path + LOCK_EXT
        with open(new_path, "wb") as f:
            f.write(scrambled)
        os.remove(full_path)

        touched.append(new_path)
        log(f"Modified: {fname} -> {os.path.basename(new_path)}")
        time.sleep(0.05)  # small delay so timestamps show mass-modification pattern

    note_path = os.path.join(SANDBOX_DIR, RANSOM_NOTE_NAME)
    with open(note_path, "w") as f:
        f.write(
            "This is a SIMULATED ransom note for a university security project.\n"
            "No real encryption occurred. Run this script with --restore to revert.\n"
        )

    elapsed = time.time() - start
    log(f"Simulation complete: {len(touched)} files modified in {elapsed:.2f}s, ransom note dropped.")
    log("If your file-integrity monitor / honeytoken system is watching this "
        "folder, check your dashboard now to see if/when it was detected.")


def restore_files():
    if not os.path.isdir(SANDBOX_DIR):
        log("Nothing to restore - sandbox_target/ does not exist.")
        return

    restored = 0
    for fname in os.listdir(SANDBOX_DIR):
        if fname == RANSOM_NOTE_NAME:
            os.remove(os.path.join(SANDBOX_DIR, fname))
            continue
        if fname.endswith(LOCK_EXT):
            locked_path = os.path.join(SANDBOX_DIR, fname)
            with open(locked_path, "rb") as f:
                scrambled = f.read()
            original = xor_bytes(scrambled, XOR_KEY)
            original_path = locked_path[: -len(LOCK_EXT)]
            with open(original_path, "wb") as f:
                f.write(original)
            os.remove(locked_path)
            restored += 1

    log(f"Restored {restored} files to their original state.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", action="store_true", help="Run the simulated attack")
    parser.add_argument("--restore", action="store_true", help="Undo the simulated attack")
    args = parser.parse_args()

    if args.run:
        run_simulation()
    elif args.restore:
        restore_files()
    else:
        parser.print_help()
