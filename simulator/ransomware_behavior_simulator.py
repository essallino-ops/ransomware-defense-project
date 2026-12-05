"""
ransomware_behavior_simulator.py

SAFE, REVERSIBLE simulator of ransomware *file-system behaviour*, used to
test the File Integrity Monitor, event generation, incident creation,
alerts, evidence collection and recovery. This is NOT ransomware:

  - It only touches files it created itself, named dummy_document_<n>.txt,
    inside a sandbox folder that carries the marker file `.rdf_sandbox`.
    Any other file in the folder is ignored. Folders without the marker are
    refused, so it can never be pointed at real user data by mistake.
  - "Encryption" is a reversible XOR with a fixed demo key - not a
    cryptosystem. Only the *pattern* is imitated (burst of rewrites,
    extension change, ransom note drop, encrypted-looking content).
  - --restore reverses every change; --run refuses to run twice in a row
    (fixes the original data-loss-on-second-run issue).
  - No network, no spreading, no persistence, no evasion.

Usage:
    python simulator/ransomware_behavior_simulator.py --run
    python simulator/ransomware_behavior_simulator.py --restore
    python simulator/ransomware_behavior_simulator.py --run --sandbox C:\\RDF-Sandbox   (folder must have been
    python simulator/ransomware_behavior_simulator.py --init C:\\RDF-Sandbox           initialised with --init)
"""

import argparse
import os
import random
import re
import sys
import time

DEFAULT_SANDBOX = os.path.join(os.path.dirname(os.path.abspath(__file__)), "sandbox_target")
MARKER = ".rdf_sandbox"
LOCK_EXT = ".locked"
XOR_KEY = 0x5A
RANSOM_NOTE_NAME = "README_RESTORE_FILES.txt"
DUMMY_RE = re.compile(r"^dummy_document_\d+\.txt$")
DUMMY_FILE_COUNT = 15


def log(msg):
    print(f"[{time.strftime('%H:%M:%S')}] {msg}")


class SandboxError(Exception):
    pass


def init_sandbox(path):
    path = os.path.abspath(path)
    os.makedirs(path, exist_ok=True)
    real = [f for f in os.listdir(path) if f != MARKER and not DUMMY_RE.match(f)]
    if real:
        raise SandboxError(f"{path} already contains other files; use an EMPTY folder for the sandbox")
    with open(os.path.join(path, MARKER), "w", encoding="utf-8") as f:
        f.write("Ransomware Defense safe-simulator sandbox. Only dummy files live here.\n")
    return path


def check_sandbox(path):
    path = os.path.abspath(path)
    if not os.path.isfile(os.path.join(path, MARKER)):
        if path == DEFAULT_SANDBOX:
            init_sandbox(path)
        else:
            raise SandboxError(f"{path} is not a simulator sandbox (missing {MARKER}). Run --init on an empty folder.")
    return path


def setup_dummy_files(sandbox):
    for i in range(DUMMY_FILE_COUNT):
        p = os.path.join(sandbox, f"dummy_document_{i}.txt")
        if not os.path.exists(p) and not os.path.exists(p + LOCK_EXT):
            with open(p, "w", encoding="utf-8") as f:
                f.write(f"This is dummy test file #{i}. Not real data.\n" * 10)


def xor_bytes(data, key=XOR_KEY):
    return bytes(b ^ key for b in data)


def _remove_with_retry(path, attempts=20):
    """Antivirus, the search indexer or a monitoring agent may hold a file for
    a moment on Windows; retry briefly instead of aborting half-way."""
    for i in range(attempts):
        try:
            os.remove(path)
            return
        except PermissionError:
            if i == attempts - 1:
                raise
            time.sleep(0.1)


def run_simulation(sandbox=DEFAULT_SANDBOX, delay=0.05):
    sandbox = check_sandbox(sandbox)
    if any(f.endswith(LOCK_EXT) for f in os.listdir(sandbox)):
        raise SandboxError("sandbox is already in the 'attacked' state - run --restore first")
    setup_dummy_files(sandbox)
    log("Starting SAFE simulated mass file modification (ransomware-like pattern)...")
    start = time.time()
    touched = 0
    rnd = random.Random(1337)
    for fname in sorted(os.listdir(sandbox)):
        if not DUMMY_RE.match(fname):
            continue  # never touch anything we did not create
        full = os.path.join(sandbox, fname)
        with open(full, "rb") as f:
            data = f.read()
        # reversible "scramble"; random-looking padding marks the content as encrypted-looking
        pad = bytes(rnd.getrandbits(8) for _ in range(8192))
        with open(full + LOCK_EXT, "wb") as f:
            f.write(len(data).to_bytes(4, "big") + xor_bytes(data) + pad)
        _remove_with_retry(full)
        touched += 1
        log(f"Modified: {fname} -> {fname}{LOCK_EXT}")
        time.sleep(delay)
    with open(os.path.join(sandbox, RANSOM_NOTE_NAME), "w", encoding="utf-8") as f:
        f.write("This is a SIMULATED ransom note for a security training project.\n"
                "No real encryption occurred. Run the simulator with --restore to revert.\n")
    log(f"Simulation complete: {touched} files in {time.time() - start:.2f}s, ransom note dropped.")
    return touched


def restore_files(sandbox=DEFAULT_SANDBOX):
    sandbox = check_sandbox(sandbox)
    restored = 0
    for fname in os.listdir(sandbox):
        full = os.path.join(sandbox, fname)
        if fname == RANSOM_NOTE_NAME:
            os.remove(full)
        elif fname.endswith(LOCK_EXT) and DUMMY_RE.match(fname[:-len(LOCK_EXT)]):
            with open(full, "rb") as f:
                blob = f.read()
            n = int.from_bytes(blob[:4], "big")
            with open(full[:-len(LOCK_EXT)], "wb") as f:
                f.write(xor_bytes(blob[4:4 + n]))
            _remove_with_retry(full)
            restored += 1
    log(f"Restored {restored} files to their original state.")
    return restored


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--run", action="store_true")
    g.add_argument("--restore", action="store_true")
    g.add_argument("--init", metavar="EMPTY_FOLDER")
    ap.add_argument("--sandbox", default=DEFAULT_SANDBOX)
    a = ap.parse_args()
    try:
        if a.init:
            log(f"Sandbox ready: {init_sandbox(a.init)}")
        elif a.run:
            run_simulation(a.sandbox)
        else:
            restore_files(a.sandbox)
    except SandboxError as e:
        log(f"Refused: {e}")
        sys.exit(2)
