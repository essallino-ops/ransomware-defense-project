"""
backend/evidence_storage.py
Private evidence storage.

Files are stored OUTSIDE any web-served directory, under random names, and
are only reachable through the authenticated, authorised and audited
`/api/v1/evidence/<id>/download` endpoint. SHA-256 is computed while the
file is being written (streaming, no full read into memory).

For cloud hosting the same interface can be backed by a private object
store bucket (S3 / R2 / GCS with public access blocked) - see
docs/DEPLOYMENT.md. Only the local implementation ships here.
"""

import hashlib
import os
import uuid


class StorageError(Exception):
    pass


class LocalEvidenceStorage:
    CHUNK = 1024 * 1024

    def __init__(self, base_dir):
        self.base_dir = os.path.abspath(base_dir)
        os.makedirs(self.base_dir, exist_ok=True)

    def _resolve(self, ref):
        path = os.path.abspath(os.path.join(self.base_dir, ref))
        if os.path.commonpath([path, self.base_dir]) != self.base_dir:
            raise StorageError("storage reference escapes the evidence store")
        return path

    def save(self, stream, max_bytes):
        """Write a stream to storage. Returns (storage_ref, sha256_hex, size)."""
        sha = hashlib.sha256()
        size = 0
        name = uuid.uuid4().hex
        ref = f"{name[:2]}/{name}.bin"
        path = self._resolve(ref)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = path + ".part"
        try:
            with open(tmp, "xb") as out:
                while True:
                    chunk = stream.read(self.CHUNK)
                    if not chunk:
                        break
                    size += len(chunk)
                    if size > max_bytes:
                        raise StorageError(f"evidence file larger than {max_bytes} bytes")
                    sha.update(chunk)
                    out.write(chunk)
            os.replace(tmp, path)
        except BaseException:
            if os.path.exists(tmp):
                os.remove(tmp)
            raise
        return ref, sha.hexdigest(), size

    def sha256(self, ref):
        sha = hashlib.sha256()
        with open(self._resolve(ref), "rb") as f:
            for chunk in iter(lambda: f.read(self.CHUNK), b""):
                sha.update(chunk)
        return sha.hexdigest()

    def exists(self, ref):
        return os.path.isfile(self._resolve(ref))

    def path(self, ref):
        return self._resolve(ref)
