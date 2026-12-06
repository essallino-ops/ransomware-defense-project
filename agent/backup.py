"""
Versioned backup of the watched folders, so files can be recovered after a
ransomware attack without paying anyone.

* Every GOOD version of a watched file is copied into the agent data folder
  (content-addressed by SHA-256, so identical content is stored once).
* Versions that look encrypted / ransom notes are never backed up (the Detector
  decides), and a copy is kept only if its hash still matches what the
  Detector saw - a file encrypted in the meantime is not stored.
* restore() always writes into a NEW folder; it never overwrites or deletes
  anything in the watched folders.
* Limits: max file size, total quota, versions per file, retention days.

Limitation (documented): the backup lives on the same disk. Ransomware running
with the user's rights could also damage it, so keep an offline/cloud backup too
and consider Microsoft Defender "Controlled Folder Access".
"""

import hashlib
import os
import shutil
import sqlite3
import threading
import time

from agent.fim import open_shared


class VersionedBackup:
    def __init__(self, root_dir, max_file_bytes=50 * 1024 * 1024, quota_bytes=2 * 1024 ** 3,
                 keep_versions=10, retention_days=30, clock=time.time):
        self.root = root_dir
        self.blob_dir = os.path.join(root_dir, "blobs")
        os.makedirs(self.blob_dir, exist_ok=True)
        self.max_file_bytes, self.quota_bytes = max_file_bytes, quota_bytes
        self.keep_versions, self.retention_days = keep_versions, retention_days
        self.clock = clock
        self._lock = threading.Lock()
        self._c = sqlite3.connect(os.path.join(root_dir, "backup_index.db"), timeout=30, check_same_thread=False)
        with self._lock:
            self._c.execute("PRAGMA journal_mode=WAL")
            self._c.execute("CREATE TABLE IF NOT EXISTS versions (id INTEGER PRIMARY KEY, path TEXT NOT NULL,"
                            " sha256 TEXT NOT NULL, size INTEGER NOT NULL, captured_at REAL NOT NULL)")
            self._c.execute("CREATE INDEX IF NOT EXISTS ix_versions_path ON versions(path, captured_at)")
            self._c.execute("CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT)")
            self._c.commit()

    # ------------------------------------------------------------- storage
    def _blob_path(self, sha):
        return os.path.join(self.blob_dir, sha[:2], sha)

    @staticmethod
    def _key(path):
        return os.path.normcase(os.path.abspath(path))

    def capture(self, path, expected_sha=None):
        """Store the current content of `path` as a new version. Returns the sha256 or None."""
        try:
            size = os.path.getsize(path)
        except OSError:
            return None
        if size > self.max_file_bytes:
            return None
        key = self._key(path)
        with self._lock:
            last = self._c.execute("SELECT sha256 FROM versions WHERE path = ? ORDER BY captured_at DESC, id DESC"
                                   " LIMIT 1", (key,)).fetchone()
        if last and expected_sha and last[0] == expected_sha:
            return expected_sha  # unchanged
        tmp = os.path.join(self.blob_dir, f".tmp-{os.getpid()}-{threading.get_ident()}")
        sha = hashlib.sha256()
        try:
            with open_shared(path) as src, open(tmp, "wb") as out:
                for chunk in iter(lambda: src.read(1024 * 1024), b""):
                    sha.update(chunk)
                    out.write(chunk)
        except OSError:
            _silent_remove(tmp)
            return None
        digest = sha.hexdigest()
        if expected_sha and digest != expected_sha:
            _silent_remove(tmp)  # file changed (maybe encrypted) after the Detector looked at it
            return None
        if last and last[0] == digest:
            _silent_remove(tmp)
            return digest
        dest = self._blob_path(digest)
        if os.path.exists(dest):
            _silent_remove(tmp)
        else:
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            os.replace(tmp, dest)
        with self._lock:
            self._c.execute("INSERT INTO versions (path, sha256, size, captured_at) VALUES (?,?,?,?)",
                            (key, digest, size, self.clock()))
            self._c.commit()
        return digest

    def mark(self, name, value):
        with self._lock:
            self._c.execute("INSERT OR REPLACE INTO meta VALUES (?, ?)", (name, str(value)))
            self._c.commit()

    def meta(self, name):
        with self._lock:
            r = self._c.execute("SELECT v FROM meta WHERE k = ?", (name,)).fetchone()
        return r[0] if r else None

    # ------------------------------------------------------------- queries
    def versions(self, path):
        with self._lock:
            return [{"sha256": s, "size": n, "captured_at": t} for s, n, t in self._c.execute(
                "SELECT sha256, size, captured_at FROM versions WHERE path = ? ORDER BY captured_at, id",
                (self._key(path),))]

    def stats(self):
        with self._lock:
            files, versions = self._c.execute("SELECT COUNT(DISTINCT path), COUNT(*) FROM versions").fetchone()
            stored = self._c.execute("SELECT COALESCE(SUM(size),0) FROM (SELECT DISTINCT sha256, size FROM versions)"
                                     ).fetchone()[0]
        return {"files": files, "versions": versions, "stored_mb": round(stored / 1024 / 1024, 2)}

    # ------------------------------------------------------------- restore
    def restore(self, source_root, dest_root, before=None, skip=None):
        """Write the newest backed-up version (captured <= `before`, epoch seconds) of every file
        under `source_root` into `dest_root`, keeping relative paths. Never touches source_root.
        Returns a list of (relative_path, sha256)."""
        src_key = self._key(source_root).rstrip("\\/") + os.sep
        dest_root = os.path.abspath(dest_root)
        if self._key(dest_root).startswith(src_key) or self._key(dest_root) == src_key.rstrip(os.sep):
            raise ValueError("Restore destination must be outside the watched folder")
        before = before if before is not None else self.clock()
        with self._lock:
            rows = self._c.execute(
                "SELECT v.path, v.sha256 FROM versions v JOIN (SELECT path, MAX(captured_at) AS t FROM versions"
                " WHERE captured_at <= ? GROUP BY path) m ON v.path = m.path AND v.captured_at = m.t",
                (before,)).fetchall()
        restored = []
        for path, sha in sorted(rows):
            if not path.startswith(src_key):
                continue
            rel = path[len(src_key):]
            if skip and skip(rel):
                continue
            blob = self._blob_path(sha)
            if not os.path.exists(blob):
                continue
            out = os.path.join(dest_root, rel)
            os.makedirs(os.path.dirname(out), exist_ok=True)
            shutil.copyfile(blob, out)
            with open(out, "rb") as f:
                if hashlib.sha256(f.read()).hexdigest() != sha:
                    raise RuntimeError(f"Backup blob for {rel} is corrupted")
            restored.append((rel, sha))
        return restored

    # --------------------------------------------------------------- prune
    def prune(self):
        """Apply retention, versions-per-file and quota. The newest version of each file is always kept."""
        now = self.clock()
        with self._lock:
            latest = {p: i for p, i in self._c.execute(
                "SELECT path, MAX(id) FROM versions GROUP BY path")}
            keep_ids = set(latest.values())
            rows = self._c.execute("SELECT id, path, sha256, size, captured_at FROM versions ORDER BY path, id DESC"
                                   ).fetchall()
            per_path, delete = {}, []
            for vid, path, _sha, _size, t in rows:
                per_path[path] = per_path.get(path, 0) + 1
                if vid in keep_ids:
                    continue
                if per_path[path] > self.keep_versions or now - t > self.retention_days * 86400:
                    delete.append(vid)
            if delete:
                self._c.executemany("DELETE FROM versions WHERE id = ?", [(i,) for i in delete])
            # quota: drop oldest non-latest versions until under the limit
            while True:
                used = self._c.execute("SELECT COALESCE(SUM(size),0) FROM (SELECT DISTINCT sha256, size FROM versions)"
                                       ).fetchone()[0]
                if used <= self.quota_bytes:
                    break
                victim = self._c.execute("SELECT id FROM versions WHERE id NOT IN (SELECT MAX(id) FROM versions"
                                         " GROUP BY path) ORDER BY captured_at LIMIT 1").fetchone()
                if not victim:
                    break
                self._c.execute("DELETE FROM versions WHERE id = ?", victim)
                delete.append(victim[0])
            self._c.commit()
            referenced = {r[0] for r in self._c.execute("SELECT DISTINCT sha256 FROM versions")}
        removed = 0
        for sub in os.listdir(self.blob_dir):
            d = os.path.join(self.blob_dir, sub)
            if not os.path.isdir(d):
                continue
            for name in os.listdir(d):
                if name not in referenced:
                    _silent_remove(os.path.join(d, name))
                    removed += 1
        return {"versions_deleted": len(delete), "blobs_deleted": removed}


def _silent_remove(path):
    try:
        os.remove(path)
    except OSError:
        pass
