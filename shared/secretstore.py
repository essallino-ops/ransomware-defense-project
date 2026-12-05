"""
shared/secretstore.py
Protects the device credential at rest.

On Windows the credential is encrypted with DPAPI (CryptProtectData), so the
stored blob can only be decrypted by the same Windows user on the same
machine - copying the config file to another PC does not leak a usable
credential. On other systems it falls back to a file readable only by the
owner (chmod 600) and says so.
"""

import base64
import os
import sys

PREFIX_DPAPI = "dpapi:"
PREFIX_PLAIN = "plain:"


def _dpapi(data: bytes, protect: bool) -> bytes:
    import ctypes
    from ctypes import wintypes

    class BLOB(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    buf = ctypes.create_string_buffer(data, len(data))
    blob_in = BLOB(len(data), buf)
    blob_out = BLOB()
    entropy_bytes = b"rdf-agent-credential-v1"
    ent_buf = ctypes.create_string_buffer(entropy_bytes, len(entropy_bytes))
    entropy = BLOB(len(entropy_bytes), ent_buf)
    fn = crypt32.CryptProtectData if protect else crypt32.CryptUnprotectData
    if protect:
        ok = fn(ctypes.byref(blob_in), None, ctypes.byref(entropy), None, None, 0x1, ctypes.byref(blob_out))
    else:
        ok = fn(ctypes.byref(blob_in), None, ctypes.byref(entropy), None, None, 0x1, ctypes.byref(blob_out))
    if not ok:
        raise OSError("DPAPI operation failed")
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        kernel32.LocalFree(blob_out.pbData)


def protect(secret: str) -> str:
    if sys.platform == "win32":
        return PREFIX_DPAPI + base64.b64encode(_dpapi(secret.encode(), True)).decode()
    return PREFIX_PLAIN + secret


def unprotect(stored: str) -> str:
    if stored.startswith(PREFIX_DPAPI):
        return _dpapi(base64.b64decode(stored[len(PREFIX_DPAPI):]), False).decode()
    if stored.startswith(PREFIX_PLAIN):
        return stored[len(PREFIX_PLAIN):]
    raise ValueError("unknown credential format")


def restrict_file(path):
    """Best effort: owner-only permissions on POSIX (Windows profile ACLs already apply)."""
    if os.name != "nt":
        os.chmod(path, 0o600)
